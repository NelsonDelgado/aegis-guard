// AegisGuard LLVM 18 Obfuscation Pass Plugin (Phase 2 — Mini-Denuvo)
//
// Selectively transforms functions marked with:
//   __attribute__((annotate("aegis_protect")))
//
// Techniques implemented:
//   1. Compile-time String Encryption:
//      Replaces constant C strings referenced inside annotated functions with
//      XOR/rolling-key encrypted byte arrays and injects a runtime decryption
//      call into a stack/local buffer, erasing plaintext literals from .rodata.
//   2. Control Flow Flattening (CFF) + Opaque Predicates:
//      Rewrites structured basic blocks into a switch-based state machine with
//      randomized 32-bit state IDs, bogus decoy states, and volatile-backed
//      mathematical opaque predicates: ((x * (x + 1)) & 1) == 0.
//
// Seed control:
//   Set AEGIS_OBF_SEED=<uint32> for deterministic builds, or omit for random per-build keys.

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Passes/PassPlugin.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Local.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <random>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace llvm;

namespace {

uint32_t getObfuscationSeed() {
    if (const char *env = std::getenv("AEGIS_OBF_SEED")) {
        return static_cast<uint32_t>(std::strtoul(env, nullptr, 0));
    }
    std::random_device rd;
    return rd();
}

// Discover all functions annotated with __attribute__((annotate("aegis_protect")))
// in deterministic order (sorted by symbol name) so AEGIS_OBF_SEED is reproducible.
SmallVector<Function *, 16> collectProtectedFunctions(Module &M) {
    SmallPtrSet<Function *, 16> Seen;
    SmallVector<Function *, 16> Targets;
    GlobalVariable *Ann = M.getNamedGlobal("llvm.global.annotations");
    if (!Ann || !Ann->hasInitializer()) {
        return Targets;
    }

    auto *Arr = dyn_cast<ConstantArray>(Ann->getInitializer());
    if (!Arr) {
        return Targets;
    }

    for (unsigned i = 0; i < Arr->getNumOperands(); ++i) {
        auto *CS = dyn_cast<ConstantStruct>(Arr->getOperand(i));
        if (!CS || CS->getNumOperands() < 2) {
            continue;
        }

        auto *Fn = dyn_cast<Function>(CS->getOperand(0)->stripPointerCasts());
        auto *StrGV = dyn_cast<GlobalVariable>(CS->getOperand(1)->stripPointerCasts());
        if (!Fn || Fn->isDeclaration() || !StrGV || !StrGV->hasInitializer()) {
            continue;
        }

        auto *CDA = dyn_cast<ConstantDataSequential>(StrGV->getInitializer());
        if (!CDA || !CDA->isCString()) {
            continue;
        }

        if (CDA->getAsCString() == "aegis_protect" && Seen.insert(Fn).second) {
            Targets.push_back(Fn);
        }
    }

    std::sort(Targets.begin(), Targets.end(),
              [](const Function *A, const Function *B) {
                  return A->getName() < B->getName();
              });
    return Targets;
}

// Emit or retrieve internal runtime string decryption helper:
//   static void __aegis_decrypt_str(uint8_t *dst, const uint8_t *src,
//                                   uint64_t len, uint8_t k0, uint8_t kstep)
Function *getOrCreateDecryptHelper(Module &M) {
    const char *HelperName = "__aegis_decrypt_str";
    if (Function *Existing = M.getFunction(HelperName)) {
        return Existing;
    }

    LLVMContext &Ctx = M.getContext();
    Type *PtrTy = PointerType::getUnqual(Ctx);
    Type *I64Ty = Type::getInt64Ty(Ctx);
    Type *I8Ty = Type::getInt8Ty(Ctx);

    FunctionType *FTy = FunctionType::get(
        Type::getVoidTy(Ctx), {PtrTy, PtrTy, I64Ty, I8Ty, I8Ty}, false);
    Function *F = Function::Create(FTy, GlobalValue::InternalLinkage, HelperName, M);
    F->addFnAttr(Attribute::NoInline);

    auto ArgIt = F->arg_begin();
    Value *Dst   = &*ArgIt++; Dst->setName("dst");
    Value *Src   = &*ArgIt++; Src->setName("src");
    Value *Len   = &*ArgIt++; Len->setName("len");
    Value *K0    = &*ArgIt++; K0->setName("k0");
    Value *KStep = &*ArgIt++; KStep->setName("kstep");

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "entry", F);
    BasicBlock *CondBB  = BasicBlock::Create(Ctx, "loop.cond", F);
    BasicBlock *BodyBB  = BasicBlock::Create(Ctx, "loop.body", F);
    BasicBlock *ExitBB  = BasicBlock::Create(Ctx, "exit", F);

    IRBuilder<> B(EntryBB);
    AllocaInst *IdxPtr = B.CreateAlloca(I64Ty, nullptr, "idx");
    B.CreateStore(ConstantInt::get(I64Ty, 0), IdxPtr);
    B.CreateBr(CondBB);

    B.SetInsertPoint(CondBB);
    Value *Idx = B.CreateLoad(I64Ty, IdxPtr, "i");
    Value *Cmp = B.CreateICmpULT(Idx, Len, "cmp");
    B.CreateCondBr(Cmp, BodyBB, ExitBB);

    B.SetInsertPoint(BodyBB);
    Value *SrcElem = B.CreateGEP(I8Ty, Src, Idx, "src.ptr");
    Value *EncByte = B.CreateLoad(I8Ty, SrcElem, "enc.byte");
    Value *Idx8    = B.CreateTrunc(Idx, I8Ty, "i8");
    Value *StepMul = B.CreateMul(Idx8, KStep, "step.mul");
    Value *KeyByte = B.CreateAdd(K0, StepMul, "key.byte");
    Value *DecByte = B.CreateXor(EncByte, KeyByte, "dec.byte");
    Value *DstElem = B.CreateGEP(I8Ty, Dst, Idx, "dst.ptr");
    B.CreateStore(DecByte, DstElem);
    Value *NextIdx = B.CreateAdd(Idx, ConstantInt::get(I64Ty, 1), "next.i");
    B.CreateStore(NextIdx, IdxPtr);
    B.CreateBr(CondBB);

    B.SetInsertPoint(ExitBB);
    B.CreateRetVoid();

    return F;
}

// Check if a GlobalVariable is a private/internal constant C-string literal worth encrypting.
bool isEncryptableStringGV(const GlobalVariable *GV) {
    if (!GV || !GV->isConstant() || !GV->hasInitializer() || !GV->hasLocalLinkage()) {
        return false;
    }
    if (GV->getName().starts_with("aegis.enc.str")) {
        return false;
    }
    auto *CDA = dyn_cast<ConstantDataArray>(GV->getInitializer());
    if (!CDA || !CDA->isCString()) {
        return false;
    }
    // Skip very short literals (e.g. "", "\n") and annotation metadata strings
    StringRef Raw = CDA->getAsCString();
    if (Raw.size() < 4 || Raw == "aegis_protect") {
        return false;
    }
    if (GV->getSection().contains("llvm.metadata")) {
        return false;
    }
    return true;
}

unsigned encryptStringsInProtectedFunctions(Module &M,
                                            ArrayRef<Function *> Targets,
                                            std::mt19937 &Rng) {
    LLVMContext &Ctx = M.getContext();
    Type *I8Ty  = Type::getInt8Ty(Ctx);
    Type *I64Ty = Type::getInt64Ty(Ctx);

    unsigned EncryptedCount = 0;
    SmallPtrSet<GlobalVariable *, 16> CandidateGVs;

    for (Function *F : Targets) {
        DenseMap<GlobalVariable *, SmallVector<Use *, 4>> UsesByGV;
        SmallVector<GlobalVariable *, 8> OrderedGVs;

        for (BasicBlock &BB : *F) {
            for (Instruction &I : BB) {
                for (Use &U : I.operands()) {
                    Value *Op = U.get();
                    auto *GV = dyn_cast<GlobalVariable>(Op->stripPointerCasts());
                    if (!isEncryptableStringGV(GV)) {
                        continue;
                    }
                    // Only rewrite direct uses of the string global (or zero-offset GEP)
                    bool IsDirect = (Op == GV);
                    if (!IsDirect) {
                        if (auto *CE = dyn_cast<ConstantExpr>(Op)) {
                            IsDirect = (CE->stripPointerCasts() == GV);
                        }
                    }
                    if (IsDirect) {
                        auto &Vec = UsesByGV[GV];
                        if (Vec.empty()) {
                            OrderedGVs.push_back(GV);
                        }
                        Vec.push_back(&U);
                    }
                }
            }
        }

        if (OrderedGVs.empty()) {
            continue;
        }

        Function *DecryptFn = getOrCreateDecryptHelper(M);
        IRBuilder<> EntryB(&F->getEntryBlock(), F->getEntryBlock().getFirstInsertionPt());

        for (GlobalVariable *OrigGV : OrderedGVs) {
            auto &Uses = UsesByGV[OrigGV];
            auto *CDA = cast<ConstantDataArray>(OrigGV->getInitializer());
            StringRef Bytes = CDA->getAsString(); // includes null terminator
            size_t N = Bytes.size();

            uint8_t K0    = static_cast<uint8_t>((Rng() % 251) + 3);
            uint8_t KStep = static_cast<uint8_t>(((Rng() % 120) * 2) + 1); // odd step

            std::vector<uint8_t> Enc(N);
            for (size_t i = 0; i < N; ++i) {
                uint8_t KeyByte = static_cast<uint8_t>(K0 + static_cast<uint8_t>(i) * KStep);
                Enc[i] = static_cast<uint8_t>(Bytes[i]) ^ KeyByte;
            }

            Constant *EncInit = ConstantDataArray::get(Ctx, Enc);
            auto *EncGV = new GlobalVariable(
                M, EncInit->getType(), true, GlobalValue::PrivateLinkage, EncInit,
                "aegis.enc.str." + std::to_string(EncryptedCount));
            EncGV->setUnnamedAddr(GlobalValue::UnnamedAddr::Global);

            // Decrypt onto a local stack buffer in the function entry block
            ArrayType *BufTy = ArrayType::get(I8Ty, N);
            AllocaInst *StackBuf = EntryB.CreateAlloca(BufTy, nullptr, "aegis.dec.buf");
            EntryB.CreateCall(DecryptFn, {
                StackBuf,
                EncGV,
                ConstantInt::get(I64Ty, N),
                ConstantInt::get(I8Ty, K0),
                ConstantInt::get(I8Ty, KStep)
            });

            for (Use *U : Uses) {
                U->set(StackBuf);
            }

            CandidateGVs.insert(OrigGV);
            ++EncryptedCount;
        }
    }

    // Remove original plaintext string globals if no remaining references exist
    for (GlobalVariable *GV : CandidateGVs) {
        GV->removeDeadConstantUsers();
        if (GV->use_empty()) {
            GV->eraseFromParent();
        }
    }

    return EncryptedCount;
}

// Get or create a volatile-loaded global seed for mathematical opaque predicates.
// Because the load is volatile, neither LLVM nor Ghidra can constant-fold it away.
GlobalVariable *getOrCreateOpaqueSeed(Module &M, std::mt19937 &Rng) {
    const char *Name = "__aegis_opaque_seed";
    if (GlobalVariable *Existing = M.getNamedGlobal(Name)) {
        return Existing;
    }
    Type *I32Ty = Type::getInt32Ty(M.getContext());
    uint32_t InitVal = (Rng() | 0x10001u);
    auto *GV = new GlobalVariable(
        M, I32Ty, false, GlobalValue::InternalLinkage,
        ConstantInt::get(I32Ty, InitVal), Name);
    return GV;
}

// Build an always-true opaque predicate: ((x * (x + 1)) & 1) == 0
Value *emitOpaqueAlwaysTrue(IRBuilder<> &B, GlobalVariable *OpaqueSeed) {
    Type *I32Ty = Type::getInt32Ty(B.getContext());
    Value *X = B.CreateLoad(I32Ty, OpaqueSeed, /*isVolatile=*/true, "opq.x");
    Value *XPlus1 = B.CreateAdd(X, ConstantInt::get(I32Ty, 1), "opq.x1");
    Value *Prod = B.CreateMul(X, XPlus1, "opq.prod");
    Value *Bit0 = B.CreateAnd(Prod, ConstantInt::get(I32Ty, 1), "opq.bit");
    return B.CreateICmpEQ(Bit0, ConstantInt::get(I32Ty, 0), "opq.true");
}

// Demote PHIs and cross-block SSA values defined in flattened blocks to stack slots.
// Must run in two passes so LoadInsts created by DemotePHIToStack that escape their
// defining block are also demoted before the switch dispatcher breaks dominance.
void fixStackAfterFlattening(Function &F, const SmallVectorImpl<BasicBlock *> &OrigBBs) {
    BasicBlock *EntryBB = &F.getEntryBlock();

    SmallVector<PHINode *, 32> Phis;
    for (BasicBlock *BB : OrigBBs) {
        for (Instruction &I : *BB) {
            if (auto *PN = dyn_cast<PHINode>(&I)) {
                Phis.push_back(PN);
            }
        }
    }
    for (PHINode *PN : Phis) {
        DemotePHIToStack(PN, EntryBB->getTerminator());
    }

    SmallVector<Instruction *, 64> Regs;
    for (BasicBlock *BB : OrigBBs) {
        for (Instruction &I : *BB) {
            if (I.getType()->isVoidTy()) {
                continue;
            }
            if (isa<AllocaInst>(&I) && I.getParent() == EntryBB) {
                continue;
            }
            bool EscapesBB = false;
            for (User *U : I.users()) {
                if (auto *UI = dyn_cast<Instruction>(U)) {
                    if (UI->getParent() != BB) {
                        EscapesBB = true;
                        break;
                    }
                }
            }
            if (EscapesBB) {
                Regs.push_back(&I);
            }
        }
    }
    for (Instruction *I : Regs) {
        DemoteRegToStack(*I, false, EntryBB->getTerminator());
    }
}

// Flatten a function's CFG into a randomized switch dispatcher with opaque predicates
// and bogus decoy states.
bool flattenFunction(Function &F, Module &M, std::mt19937 &Rng) {
    if (F.isDeclaration() || F.size() < 2) {
        return false;
    }

    // Skip functions with EH, indirectbr, or existing switch instructions to stay 100% safe
    for (BasicBlock &BB : F) {
        Instruction *Term = BB.getTerminator();
        if (isa<InvokeInst>(Term) || isa<IndirectBrInst>(Term) || isa<SwitchInst>(Term)) {
            return false;
        }
        for (Instruction &I : BB) {
            if (isa<LandingPadInst>(I)) {
                return false;
            }
        }
    }

    LLVMContext &Ctx = F.getContext();
    IntegerType *I32Ty = Type::getInt32Ty(Ctx);

    // Collect original basic blocks (excluding entry)
    SmallVector<BasicBlock *, 32> OrigBBs;
    for (BasicBlock &BB : F) {
        OrigBBs.push_back(&BB);
    }

    BasicBlock *EntryBB = OrigBBs.front();
    OrigBBs.erase(OrigBBs.begin());

    auto *EntryBr = dyn_cast<BranchInst>(EntryBB->getTerminator());
    if (!EntryBr) {
        return false;
    }

    const size_t FinalBlockCount = OrigBBs.size() + (EntryBr->isConditional() ? 1 : 0);
    if (FinalBlockCount < 2) {
        return false;
    }

    // If entry ends with a conditional branch, split right before its terminator
    // so entry only holds allocas, init code, and switchVar setup.
    if (EntryBr->isConditional()) {
        BasicBlock *SplitBB = EntryBB->splitBasicBlock(EntryBr, "cff.entry.split");
        OrigBBs.insert(OrigBBs.begin(), SplitBB);
    }

    // Assign each original block a unique randomized 32-bit state ID
    std::unordered_map<BasicBlock *, uint32_t> StateIDs;
    std::unordered_set<uint32_t> UsedIDs;
    auto NextUniqueID = [&]() -> uint32_t {
        uint32_t id = 0;
        do {
            id = Rng();
        } while (id == 0 || !UsedIDs.insert(id).second);
        return id;
    };

    for (BasicBlock *BB : OrigBBs) {
        StateIDs[BB] = NextUniqueID();
    }

    // Create two bogus decoy states to pollute the decompiled CFG in Ghidra
    uint32_t BogusState1 = NextUniqueID();
    uint32_t BogusState2 = NextUniqueID();

    // Remove entry's old terminator (we'll point entry to loopEntry)
    BasicBlock *FirstTarget = nullptr;
    if (auto *EntryBr = dyn_cast<BranchInst>(EntryBB->getTerminator())) {
        FirstTarget = EntryBr->getSuccessor(0);
    } else {
        return false;
    }

    // Demote PHIs and cross-block values BEFORE rewriting edges into the dispatcher
    fixStackAfterFlattening(F, OrigBBs);

    GlobalVariable *OpaqueSeed = getOrCreateOpaqueSeed(M, Rng);

    // Create switch state variable in entry block
    IRBuilder<> EntryB(&EntryBB->front());
    AllocaInst *SwitchVar = EntryB.CreateAlloca(I32Ty, nullptr, "aegis.cff.state");

    EntryBB->getTerminator()->eraseFromParent();
    IRBuilder<> EntryEndB(EntryBB);
    EntryEndB.CreateStore(ConstantInt::get(I32Ty, StateIDs[FirstTarget]), SwitchVar);

    BasicBlock *LoopEntry = BasicBlock::Create(Ctx, "cff.dispatch", &F);
    BasicBlock *LoopEnd   = BasicBlock::Create(Ctx, "cff.loopend", &F);
    BasicBlock *DefaultBB = BasicBlock::Create(Ctx, "cff.default", &F);
    BasicBlock *DecoyBB1  = BasicBlock::Create(Ctx, "cff.decoy1", &F);
    BasicBlock *DecoyBB2  = BasicBlock::Create(Ctx, "cff.decoy2", &F);

    EntryEndB.CreateBr(LoopEntry);

    IRBuilder<> DefB(DefaultBB);
    DefB.CreateBr(LoopEnd);

    IRBuilder<> LoopEndB(LoopEnd);
    LoopEndB.CreateBr(LoopEntry);

    // Populate decoy blocks with realistic-looking dead state updates
    {
        IRBuilder<> D1(DecoyBB1);
        Value *Cur = D1.CreateLoad(I32Ty, SwitchVar);
        Value *Mut = D1.CreateXor(Cur, ConstantInt::get(I32Ty, BogusState2));
        D1.CreateStore(Mut, SwitchVar);
        D1.CreateBr(LoopEnd);

        IRBuilder<> D2(DecoyBB2);
        Value *Cur2 = D2.CreateLoad(I32Ty, SwitchVar);
        Value *Mut2 = D2.CreateAdd(Cur2, ConstantInt::get(I32Ty, StateIDs[FirstTarget]));
        D2.CreateStore(Mut2, SwitchVar);
        D2.CreateBr(LoopEnd);
    }

    // Build switch dispatcher
    IRBuilder<> DispB(LoopEntry);
    Value *LoadedState = DispB.CreateLoad(I32Ty, SwitchVar, "cff.cur");
    SwitchInst *Sw = DispB.CreateSwitch(LoadedState, DefaultBB, OrigBBs.size() + 2);

    Sw->addCase(ConstantInt::get(I32Ty, BogusState1), DecoyBB1);
    Sw->addCase(ConstantInt::get(I32Ty, BogusState2), DecoyBB2);

    for (BasicBlock *BB : OrigBBs) {
        BB->moveBefore(LoopEnd);
        Sw->addCase(ConstantInt::get(I32Ty, StateIDs[BB]), BB);

        Instruction *Term = BB->getTerminator();
        if (isa<ReturnInst>(Term) || isa<UnreachableInst>(Term)) {
            continue;
        }

        auto *Br = dyn_cast<BranchInst>(Term);
        if (!Br) {
            continue;
        }

        IRBuilder<> BBEnd(Term);
        if (Br->isUnconditional()) {
            BasicBlock *Succ = Br->getSuccessor(0);
            uint32_t RealNext = StateIDs[Succ];
            // Obfuscate constant transition with always-true opaque predicate
            Value *OpqTrue = emitOpaqueAlwaysTrue(BBEnd, OpaqueSeed);
            Value *NextVal = BBEnd.CreateSelect(
                OpqTrue,
                ConstantInt::get(I32Ty, RealNext),
                ConstantInt::get(I32Ty, BogusState1),
                "cff.next");
            BBEnd.CreateStore(NextVal, SwitchVar);
            BBEnd.CreateBr(LoopEnd);
            Term->eraseFromParent();
        } else {
            Value *Cond = Br->getCondition();
            BasicBlock *TrueBB  = Br->getSuccessor(0);
            BasicBlock *FalseBB = Br->getSuccessor(1);

            Value *OpqTrue = emitOpaqueAlwaysTrue(BBEnd, OpaqueSeed);
            Value *Chosen  = BBEnd.CreateSelect(
                Cond,
                ConstantInt::get(I32Ty, StateIDs[TrueBB]),
                ConstantInt::get(I32Ty, StateIDs[FalseBB]),
                "cff.cond.next");
            Value *Guarded = BBEnd.CreateSelect(
                OpqTrue,
                Chosen,
                ConstantInt::get(I32Ty, BogusState2),
                "cff.guarded.next");
            BBEnd.CreateStore(Guarded, SwitchVar);
            BBEnd.CreateBr(LoopEnd);
            Term->eraseFromParent();
        }
    }

    if (verifyFunction(F, &errs())) {
        errs() << "[aegis-llvm-pass] ERROR: IR verification failed for " << F.getName() << "\n";
        std::abort();
    }

    return true;
}

class AegisObfuscatorPass : public PassInfoMixin<AegisObfuscatorPass> {
public:
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        auto Targets = collectProtectedFunctions(M);
        if (Targets.empty()) {
            return PreservedAnalyses::all();
        }

        uint32_t Seed = getObfuscationSeed();
        std::mt19937 Rng(Seed);

        unsigned EncStrings = encryptStringsInProtectedFunctions(M, Targets, Rng);
        unsigned FlattenedFns = 0;

        for (Function *F : Targets) {
            if (flattenFunction(*F, M, Rng)) {
                ++FlattenedFns;
            }
        }

        errs() << "[aegis-llvm-pass] Module=" << M.getName()
               << " | seed=0x";
        errs().write_hex(Seed);
        errs() << " | annotated=" << Targets.size()
               << " | encrypted_strings=" << EncStrings
               << " | flattened_fns=" << FlattenedFns << "\n";

        return PreservedAnalyses::none();
    }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {
        LLVM_PLUGIN_API_VERSION,
        "AegisObfuscator",
        "v0.2",
        [](PassBuilder &PB) {
            // Run at the very end of the optimization pipeline so LLVM does not
            // optimize away our CFF dispatcher or opaque predicates.
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) {
                    MPM.addPass(AegisObfuscatorPass());
                });
            // Also allow explicit invocation via opt -passes=aegis-obfuscate
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                    if (Name == "aegis-obfuscate") {
                        MPM.addPass(AegisObfuscatorPass());
                        return true;
                    }
                    return false;
                });
        }
    };
}
