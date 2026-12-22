#!/usr/bin/env python3
"""Export docs/relatorio_aegisguard.md to an academic-style A4 PDF using WeasyPrint."""

from __future__ import annotations

import argparse
import html as html_lib
import re
import sys
from pathlib import Path

try:
    import markdown
    import weasyprint
except ImportError as exc:
    sys.exit(f"[report-pdf] ERROR: missing Python dependency ({exc}). Install python3-markdown and weasyprint.")


ARCHITECTURE_SVG = """
<div class="diagram-box">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 780 452" width="100%" role="img" aria-label="Arquitetura global do AegisGuard">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#334155"/>
    </marker>
    <marker id="arrow-blue" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#1b365d"/>
    </marker>
    <marker id="arrow-red" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#b91c1c"/>
    </marker>
    <marker id="arrow-dashed" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#b45309"/>
    </marker>
    <style>
      .grp-title { font-family: "Liberation Sans", "DejaVu Sans", sans-serif; font-size: 11px; font-weight: 700; fill: #1b365d; }
      .node-title { font-family: "Liberation Sans", "DejaVu Sans", sans-serif; font-size: 10.5px; font-weight: 700; fill: #0f172a; }
      .node-sub { font-family: "Liberation Sans", "DejaVu Sans", sans-serif; font-size: 9px; fill: #334155; }
      .edge-lbl { font-family: "Liberation Sans", "DejaVu Sans", sans-serif; font-size: 8.5px; fill: #334155; }
      .edge-warn { font-family: "Liberation Sans", "DejaVu Sans", sans-serif; font-size: 8.5px; fill: #92400e; font-weight: 600; }
    </style>
  </defs>

  <!-- Group 1: Build Pipeline -->
  <rect x="34" y="10" width="734" height="94" rx="8" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.2"/>
  <text x="46" y="28" class="grp-title">1. Cadeia de Proteção em Compilação (Fases 1 e 2 — Mini-Denuvo)</text>

  <rect x="48" y="40" width="146" height="52" rx="6" fill="#ffffff" stroke="#1b365d" stroke-width="1.3"/>
  <text x="121" y="62" text-anchor="middle" class="node-title">Código-Fonte C++20</text>
  <text x="121" y="77" text-anchor="middle" class="node-sub">target-app/client</text>

  <rect x="226" y="40" width="154" height="52" rx="6" fill="#ffffff" stroke="#1b365d" stroke-width="1.3"/>
  <text x="303" y="62" text-anchor="middle" class="node-title">Pass LLVM 18</text>
  <text x="303" y="77" text-anchor="middle" class="node-sub">CFF + Cifra de Strings</text>

  <rect x="412" y="40" width="154" height="52" rx="6" fill="#ffffff" stroke="#1b365d" stroke-width="1.3"/>
  <text x="489" y="62" text-anchor="middle" class="node-title">VM de Bytecode</text>
  <text x="489" y="77" text-anchor="middle" class="node-sub">18 Opcodes Aleatórios</text>

  <rect x="598" y="40" width="156" height="52" rx="6" fill="#e0ecff" stroke="#1b365d" stroke-width="1.5"/>
  <text x="676" y="62" text-anchor="middle" class="node-title">Binário Protegido</text>
  <text x="676" y="77" text-anchor="middle" class="node-sub">ELF + VM + Selo SHA-256</text>

  <line x1="194" y1="66" x2="224" y2="66" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>
  <line x1="380" y1="66" x2="410" y2="66" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>
  <line x1="566" y1="66" x2="596" y2="66" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>

  <!-- Group 2: Isolated Linux VM -->
  <rect x="34" y="132" width="490" height="198" rx="8" fill="#f8fafc" stroke="#64748b" stroke-width="1.2"/>
  <text x="46" y="150" class="grp-title">2. Máquina Virtual Linux Isolada (Ring 3 + Ring 0 — Lima Ubuntu 24.04)</text>

  <!-- Ring 3 Process -->
  <rect x="50" y="168" width="212" height="62" rx="6" fill="#ecfdf5" stroke="#0f766e" stroke-width="1.5"/>
  <text x="156" y="189" text-anchor="middle" class="node-title">Processo Protegido (Ring 3)</text>
  <text x="156" y="204" text-anchor="middle" class="node-sub">runtime-guard: SHA-256 de .text,</text>
  <text x="156" y="217" text-anchor="middle" class="node-sub">breakpoints 0xCC, LD_PRELOAD/dlsym</text>

  <!-- Ring 0 Kernel Guard -->
  <rect x="50" y="258" width="212" height="58" rx="6" fill="#eff6ff" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="156" y="279" text-anchor="middle" class="node-title">Guarda de Kernel (Ring 0)</text>
  <text x="156" y="294" text-anchor="middle" class="node-sub">eBPF LSM (Rust/Aya) + LKM (/dev/aegis)</text>
  <text x="156" y="307" text-anchor="middle" class="node-sub">RingBuf + Maple Tree VMA</text>

  <!-- External Red Team -->
  <rect x="314" y="258" width="196" height="58" rx="6" fill="#fef2f2" stroke="#b91c1c" stroke-width="1.4"/>
  <text x="412" y="279" text-anchor="middle" class="node-title">Processos Externos / Red Team</text>
  <text x="412" y="294" text-anchor="middle" class="node-sub">mem-reader, gdb -p, SIGSTOP,</text>
  <text x="412" y="307" text-anchor="middle" class="node-sub">process_vm_readv (EPERM)</text>

  <!-- Build -> Ring 3 Process (routes right of Group 2 title, enters Ring 3 from right side) -->
  <path d="M 676 92 L 676 118 L 498 118 L 498 199 L 264 199" fill="none" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>
  <text x="382" y="192" text-anchor="middle" class="edge-lbl">Execução do binário selado</text>

  <!-- Ring 3 <-> Ring 0 Telemetry -->
  <line x1="156" y1="230" x2="156" y2="256" stroke="#334155" stroke-width="1.3" marker-start="url(#arrow)" marker-end="url(#arrow)"/>
  <text x="164" y="247" class="edge-lbl">Socket Unix / /dev/aegis (Telemetria)</text>

  <!-- Ring 0 -> External Red Team -->
  <line x1="262" y1="287" x2="312" y2="287" stroke="#b91c1c" stroke-width="1.5" marker-end="url(#arrow-red)"/>
  <text x="287" y="278" text-anchor="middle" class="edge-lbl" style="fill:#991b1b;font-weight:700;">Bloqueia</text>

  <!-- Group 3: Out of Band QEMU Lab -->
  <rect x="540" y="132" width="228" height="198" rx="8" fill="#fffbeb" stroke="#d97706" stroke-width="1.2" stroke-dasharray="5 3"/>
  <text x="552" y="150" class="grp-title" style="fill:#92400e;">3. Lab Fora de Banda (Fase 7)</text>

  <rect x="556" y="178" width="196" height="82" rx="6" fill="#ffffff" stroke="#b45309" stroke-width="1.3"/>
  <text x="654" y="200" text-anchor="middle" class="node-title" style="fill:#78350f;">DMA Físico e Hipervisor</text>
  <text x="654" y="216" text-anchor="middle" class="node-sub">Leitura RAM fora do Ring 0</text>
  <text x="654" y="230" text-anchor="middle" class="node-sub">Anel Ring -1 (QEMU / Intel VT-d)</text>
  <text x="654" y="244" text-anchor="middle" class="node-sub">Sinais: IOMMU, CPUID, RDTSC</text>

  <line x1="556" y1="219" x2="526" y2="219" stroke="#b45309" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#arrow-dashed)"/>
  <text x="654" y="286" text-anchor="middle" class="edge-warn">Fronteira onde Ring 0 não basta</text>
  <text x="654" y="300" text-anchor="middle" class="node-sub">Compensação: autoridade no servidor</text>

  <!-- Group 4: Authoritative Server -->
  <rect x="34" y="356" width="734" height="82" rx="8" fill="#f1f5f9" stroke="#1b365d" stroke-width="1.4"/>
  <text x="48" y="375" class="grp-title">4. Servidor Autoritativo e Verificador de Atestação (Rust + Tokio)</text>

  <rect x="190" y="386" width="424" height="40" rx="6" fill="#1b365d"/>
  <text x="402" y="403" text-anchor="middle" class="node-title" style="fill:#ffffff;">target-app/server — Estado do Jogo + Atestação Criptográfica</text>
  <text x="402" y="417" text-anchor="middle" class="node-sub" style="fill:#dbeafe;">Validação de integridade, nonces únicos e lista branca de hashes .text</text>

  <!-- Ring 3 Process <-> Authoritative Server (clean left gutter, zero label overlap) -->
  <path d="M 48 199 L 14 199 L 14 406 L 188 406" fill="none" stroke="#1b365d" stroke-width="1.6" marker-start="url(#arrow-blue)" marker-end="url(#arrow-blue)"/>
  <text x="26" y="348" class="edge-lbl" style="fill:#1b365d;font-weight:700;">TCP + Atestação Assinada (Ring 3 ↔ Servidor)</text>
</svg>
</div>
"""


CSS_STYLE = """
@page {
    size: A4;
    margin: 2.3cm 1.8cm 2.3cm 1.8cm;
    @top-left {
        content: "AegisGuard — Relatório Técnico Evolutivo";
        font-family: "Liberation Sans", "DejaVu Sans", sans-serif;
        font-size: 8.5pt;
        color: #64748b;
        border-bottom: 0.6pt solid #cbd5e1;
        padding-bottom: 4pt;
        margin-bottom: 10pt;
    }
    @top-right {
        content: "Ano Letivo 2026/2027";
        font-family: "Liberation Sans", "DejaVu Sans", sans-serif;
        font-size: 8.5pt;
        color: #64748b;
        border-bottom: 0.6pt solid #cbd5e1;
        padding-bottom: 4pt;
        margin-bottom: 10pt;
    }
    @bottom-left {
        content: "Nelson Delgado, n.º 123525";
        font-family: "Liberation Sans", "DejaVu Sans", sans-serif;
        font-size: 8.5pt;
        color: #64748b;
        border-top: 0.6pt solid #cbd5e1;
        padding-top: 5pt;
        margin-top: 10pt;
    }
    @bottom-right {
        content: "Página " counter(page) " de " counter(pages);
        font-family: "Liberation Sans", "DejaVu Sans", sans-serif;
        font-size: 8.5pt;
        color: #475569;
        border-top: 0.6pt solid #cbd5e1;
        padding-top: 5pt;
        margin-top: 10pt;
    }
}

@page :first {
    margin: 2.2cm 2.0cm 2.0cm 2.0cm;
    @top-left { content: none; border: none; }
    @top-right { content: none; border: none; }
    @bottom-left { content: none; border: none; }
    @bottom-right { content: none; border: none; }
}

* {
    box-sizing: border-box;
}

body {
    font-family: "Liberation Sans", "DejaVu Sans", sans-serif;
    font-size: 10pt;
    line-height: 1.5;
    color: #1e293b;
    text-align: justify;
    hyphens: auto;
}

/* Cover page */
.cover-page {
    page-break-after: always;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    min-height: 23.2cm;
    text-align: left;
}

.cover-top {
    border-top: 5pt solid #1b365d;
    padding-top: 16pt;
}

.cover-kicker {
    font-size: 10pt;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: #1b365d;
    margin: 0 0 8pt 0;
}

.cover-area {
    font-size: 10.5pt;
    color: #475569;
    margin: 0 0 30pt 0;
}

.cover-title {
    font-size: 23pt;
    line-height: 1.2;
    font-weight: 700;
    color: #0f172a;
    margin: 0 0 12pt 0;
}

.cover-subtitle {
    font-size: 11.5pt;
    line-height: 1.4;
    color: #1b365d;
    font-weight: 600;
    margin: 0 0 24pt 0;
}

.cover-meta {
    background: #f8fafc;
    border-left: 3.5pt solid #1b365d;
    padding: 11pt 14pt;
    margin: 8pt 0 22pt 0;
    font-size: 9.6pt;
    line-height: 1.6;
}

.cover-meta p {
    margin: 2pt 0;
}

.cover-versions h3 {
    font-size: 9.8pt;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #1b365d;
    margin: 0 0 8pt 0;
}

.cover-footer {
    border-top: 0.8pt solid #cbd5e1;
    padding-top: 10pt;
    font-size: 9.2pt;
    color: #475569;
    display: flex;
    justify-content: space-between;
}

/* Headings */
h2 {
    font-size: 14.5pt;
    color: #1b365d;
    border-bottom: 1.2pt solid #1b365d;
    padding-bottom: 4pt;
    margin-top: 20pt;
    margin-bottom: 10pt;
    break-after: avoid;
    text-align: left;
}

h2.page-break-before {
    page-break-before: always;
    margin-top: 0;
}

h3 {
    font-size: 11.6pt;
    color: #0f172a;
    margin-top: 15pt;
    margin-bottom: 6pt;
    break-after: avoid;
    text-align: left;
}

h4 {
    font-size: 9.8pt;
    font-weight: 700;
    margin-top: 11pt;
    margin-bottom: 5pt;
    padding: 3.5pt 8pt;
    border-radius: 3pt;
    break-after: avoid;
    text-align: left;
}

h4.layer-simple {
    background: #ecfdf5;
    border-left: 3pt solid #0f766e;
    color: #115e59;
}

h4.layer-tech {
    background: #eff6ff;
    border-left: 3pt solid #1b365d;
    color: #1b365d;
}

h4.layer-val {
    background: #f8fafc;
    border-left: 3pt solid #64748b;
    color: #334155;
}

p {
    margin: 0 0 8pt 0;
    orphans: 3;
    widows: 3;
}

ul, ol {
    margin: 4pt 0 9pt 0;
    padding-left: 18pt;
    text-align: left;
}

ul ul, ol ul, ul ol, ol ol {
    margin-top: 4pt;
    margin-bottom: 4pt;
}

li {
    margin-bottom: 4pt;
    orphans: 3;
    widows: 3;
    text-align: left;
}

blockquote {
    margin: 10pt 0;
    padding: 9pt 12pt;
    background: #f8fafc;
    border-left: 3pt solid #1b365d;
    color: #0f172a;
    font-style: italic;
    break-inside: avoid;
}

blockquote p {
    margin: 0;
    text-align: left;
}

code {
    font-family: "Liberation Mono", "DejaVu Sans Mono", monospace;
    font-size: 8.4pt;
    background: #f1f5f9;
    color: #0f172a;
    padding: 0.8pt 2.6pt;
    border-radius: 2.5pt;
    overflow-wrap: anywhere;
}

pre {
    background: #f8fafc;
    border: 0.7pt solid #cbd5e1;
    border-radius: 4pt;
    padding: 8pt 10pt;
    overflow-x: auto;
    font-size: 8.2pt;
    line-height: 1.4;
    break-inside: avoid;
}

pre code {
    background: transparent;
    padding: 0;
}

hr {
    border: none;
    border-top: 0.6pt solid #e2e8f0;
    margin: 14pt 0;
}

/* Tables */
table {
    width: 100%;
    max-width: 100%;
    border-collapse: collapse;
    margin: 10pt 0 13pt 0;
    font-size: 8.3pt;
    line-height: 1.38;
    text-align: left;
    table-layout: fixed;
}

thead {
    display: table-header-group;
}

tr {
    break-inside: avoid;
}

th {
    background: #1b365d;
    color: #ffffff;
    font-weight: 700;
    padding: 5.5pt 6pt;
    border: 0.6pt solid #1b365d;
    vertical-align: bottom;
    overflow-wrap: break-word;
}

th code {
    background: rgba(255, 255, 255, 0.16);
    color: #ffffff;
    font-size: 7.9pt;
}

td {
    padding: 5pt 6pt;
    border: 0.6pt solid #cbd5e1;
    vertical-align: top;
    overflow-wrap: anywhere;
    word-break: break-word;
}

td code {
    font-size: 7.8pt;
}

tbody tr:nth-child(even) {
    background: #f8fafc;
}

/* Diagram & caption */
.diagram-box {
    margin: 12pt 0 6pt 0;
    padding: 8pt;
    background: #ffffff;
    border: 0.8pt solid #cbd5e1;
    border-radius: 6pt;
    break-inside: avoid;
}

p.caption {
    font-size: 8.8pt;
    color: #475569;
    text-align: center;
    margin-top: 2pt;
    margin-bottom: 12pt;
}

/* References */
.references p {
    text-align: left;
    padding-left: 20pt;
    text-indent: -20pt;
    font-size: 9pt;
    margin-bottom: 6pt;
    overflow-wrap: anywhere;
}

/* Dynamic Academic Table of Contents with page numbers */
.toc {
    margin-top: 8pt;
}

.toc-list {
    list-style: none;
    padding-left: 0;
    margin: 0;
}

.toc-item {
    margin: 0 0 3.2pt 0;
    line-height: 1.38;
}

.toc-item.toc-h2 {
    font-weight: 700;
    color: #0f172a;
    margin-top: 6pt;
}

.toc-item.toc-h3 {
    padding-left: 16pt;
    font-weight: 400;
    color: #334155;
    font-size: 9.5pt;
}

.toc-item a {
    color: inherit;
    text-decoration: none;
    display: block;
}

.toc-item a::after {
    content: " " leader('.') " " target-counter(attr(href), page);
    font-weight: 400;
    color: #475569;
}
"""


def inject_table_colgroups(html_str: str) -> str:
    """Assign proportional <colgroup> widths so fixed-layout tables never clip or look cramped."""

    def pick_widths(headers: list[str]) -> list[str] | None:
        n = len(headers)
        first = headers[0].lower() if headers else ""
        if n == 3:
            if "acrónimo" in first:
                return ["15%", "28%", "57%"]
            if "componente" in first:
                return ["22%", "38%", "40%"]
            if "decisão" in first:
                return ["27%", "21%", "52%"]
            if "cenário testado" in first and "saída" in headers[2].lower():
                return ["32%", "56%", "12%"]
            if "cenário testado" in first:
                return ["26%", "26%", "48%"]
            if "teste executado" in first:
                return ["27%", "22%", "51%"]
            if "teste automatizado" in first:
                return ["25%", "35%", "40%"]
            return ["28%", "28%", "44%"]
        if n == 4:
            if "versão" in first:
                return ["15%", "19%", "53%", "13%"]
            if "fase" == first:
                return ["8%", "52%", "24%", "16%"]
            if "vetor de ataque externo" in first:
                return ["23%", "24%", "23%", "30%"]
            if "cenário na demonstração" in first:
                return ["22%", "22%", "28%", "28%"]
            if "indicador medido" in first:
                return ["24%", "18%", "25%", "33%"]
            return ["24%", "24%", "26%", "26%"]
        if n == 5:
            if first == "id":
                return ["6%", "22%", "13%", "12%", "47%"]
            if "vetor de ataque" in first:
                return ["19%", "14%", "15%", "29%", "23%"]
            return ["20%", "20%", "20%", "20%", "20%"]
        if n == 6:
            if "ambiente" in first:
                return ["22%", "14%", "18%", "11%", "17%", "18%"]
            if first == "id":
                return ["6%", "27%", "9%", "10%", "12%", "36%"]
        return None

    def repl(match: re.Match[str]) -> str:
        tbl = match.group(0)
        headers = [
            re.sub(r"<[^>]+>", "", h).strip()
            for h in re.findall(r"<th[^>]*>(.*?)</th>", tbl, flags=re.DOTALL)
        ]
        widths = pick_widths(headers)
        if not widths:
            return tbl
        cols = "".join(f'<col style="width:{w};"/>' for w in widths)
        return tbl.replace("<table>", f"<table>\n<colgroup>{cols}</colgroup>", 1)

    return re.sub(r"<table>.*?</table>", repl, html_str, flags=re.DOTALL)


def split_cover_and_body(md_text: str) -> tuple[str, str]:
    """Split front-matter cover block (before '## Resumo') from main document."""
    normalized = md_text.replace("\r\n", "\n")
    marker = "\n## Resumo\n"
    idx = normalized.find(marker)
    if idx == -1:
        return "", normalized
    cover_md = normalized[:idx].strip()
    body_md = normalized[idx + 1 :].strip()
    cover_md = re.sub(r"\n---\s*$", "", cover_md).strip()
    return cover_md, body_md


def build_cover_html(cover_md: str) -> str:
    """Build dedicated academic cover page HTML from top markdown section."""
    lines = cover_md.splitlines()
    title = "AegisGuard: Arquitetura de Anti-Tamper e Anti-Cheat em Kernel Linux"
    subtitle = ""
    meta_lines: list[str] = []
    table_lines: list[str] = []
    in_table = False

    for line in lines:
        stripped = line.strip()
        if not stripped:
            in_table = False
            continue
        if stripped.startswith("# "):
            title = stripped[2:].strip()
        elif stripped.startswith("|"):
            in_table = True
            table_lines.append(line)
        elif in_table:
            in_table = False
        elif not subtitle and stripped.startswith("**Relatório"):
            subtitle = stripped.strip("*").strip()
        elif stripped.startswith("**"):
            meta_lines.append(stripped)

    md_ext = ["tables"]
    meta_html_parts: list[str] = []
    for line in meta_lines:
        rendered = markdown.markdown(line, extensions=md_ext).strip()
        if rendered.startswith("<p>") and rendered.endswith("</p>"):
            meta_html_parts.append(rendered)
        else:
            meta_html_parts.append(f"<p>{rendered}</p>")
    meta_html = "\n".join(meta_html_parts)

    table_html = markdown.markdown("\n".join(table_lines), extensions=md_ext) if table_lines else ""
    table_html = inject_table_colgroups(table_html)

    return f"""
    <section class="cover-page">
      <div class="cover-top">
        <p class="cover-kicker">Relatório Técnico de Engenharia de Segurança</p>
        <p class="cover-area">Tecnologias Digitais e Segurança da Informação</p>
        <h1 class="cover-title">{html_lib.escape(title)}</h1>
        <p class="cover-subtitle">{html_lib.escape(subtitle)}</p>
        <div class="cover-meta">
          {meta_html}
        </div>
      </div>
      <div class="cover-versions">
        <h3>Controlo de Versões do Relatório</h3>
        {table_html}
      </div>
      <div class="cover-footer">
        <span>Projeto AegisGuard (Ambiente Laboratorial Linux Isolado)</span>
        <span>Ano Letivo 2026/2027</span>
      </div>
    </section>
    """


def enhance_body_html(body_md: str) -> str:
    """Convert markdown body to HTML with SVG diagram and semantic academic styling."""
    # Replace only the primary architecture Mermaid block with crisp vector SVG
    body_md = re.sub(
        r"```mermaid\s*\n.*?```",
        "\nAEGIS_DIAGRAM_PLACEHOLDER\n",
        body_md,
        count=1,
        flags=re.DOTALL,
    )

    # Remove top-level horizontal rules outside fenced code blocks
    cleaned_lines: list[str] = []
    in_fence = False
    for line in body_md.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            cleaned_lines.append(line)
        elif not in_fence and line.strip() == "---":
            cleaned_lines.append("")
        else:
            cleaned_lines.append(line)
    body_md = "\n".join(cleaned_lines)

    html = markdown.markdown(
        body_md,
        extensions=["tables", "fenced_code", "sane_lists"],
    )

    html = html.replace("<p>AEGIS_DIAGRAM_PLACEHOLDER</p>", ARCHITECTURE_SVG)

    # Clean any escaped pipes inside inline <code> tags produced from Markdown tables
    html = re.sub(
        r"<code>(.*?)</code>",
        lambda m: f"<code>{m.group(1).replace(r'\|', '|')}</code>",
        html,
        flags=re.DOTALL,
    )

    # Style figure captions explicitly without affecting blockquotes
    html = re.sub(
        r"<p><em>(Figura \d+:.*?)</em></p>",
        r'<p class="caption"><em>\1</em></p>',
        html,
        flags=re.DOTALL,
    )

    # Add semantic classes to dual-audience subheadings (handles inline <code> inside <h4>)
    html = re.sub(
        r"<h4>(Explicação simples.*?)</h4>",
        r'<h4 class="layer-simple">\1</h4>',
        html,
        flags=re.DOTALL,
    )
    html = re.sub(
        r"<h4>(Detalhe técnico.*?)</h4>",
        r'<h4 class="layer-tech">\1</h4>',
        html,
        flags=re.DOTALL,
    )
    html = re.sub(
        r"<h4>(Validação experimental.*?)</h4>",
        r'<h4 class="layer-val">\1</h4>',
        html,
        flags=re.DOTALL,
    )

    # Force clean page breaks for major structural sections
    for section_title in [
        "Acrónimos e Abreviaturas",
        "Índice",
        "1. Introdução",
        "9. Modelo de ameaças, limitações e fronteiras de confiança",
        "10. Conclusões finais",
        "Referências",
    ]:
        html = html.replace(
            f"<h2>{section_title}</h2>",
            f'<h2 class="page-break-before">{section_title}</h2>',
        )

    # Assign stable anchor IDs to every h2 and h3, and build dynamic TOC with page numbers
    toc_entries: list[tuple[str, str, str]] = []
    heading_counter = 0

    def add_heading_id(match: re.Match[str]) -> str:
        nonlocal heading_counter
        tag = match.group(1)
        attrs = match.group(2)
        title = match.group(3)
        heading_counter += 1
        hid = f"sec-{heading_counter}"
        plain_title = re.sub(r"<[^>]+>", "", title).strip()
        if plain_title not in {"Índice"}:
            toc_entries.append((tag, hid, plain_title))
        return f'<{tag}{attrs} id="{hid}">{title}</{tag}>'

    html = re.sub(r"<(h[23])([^>]*)>(.*?)</\1>", add_heading_id, html)

    toc_items_html = "\n".join(
        f'<li class="toc-item toc-{tag}"><a href="#{hid}">{html_lib.escape(title)}</a></li>'
        for tag, hid, title in toc_entries
    )
    toc_nav = f'<nav class="toc"><ul class="toc-list">\n{toc_items_html}\n</ul></nav>'

    # Replace the static markdown Índice body safely via callback
    html = re.sub(
        r'(<h2[^>]*>Índice</h2>)(.*?)(?=<h2[^>]*>|\Z)',
        lambda m: f"{m.group(1)}\n{toc_nav}\n",
        html,
        count=1,
        flags=re.DOTALL,
    )

    # Wrap Referências items for hanging indent
    ref_match = re.search(
        r'(<h2[^>]*>Referências</h2>)(.*?)(?=<h2[^>]*>|\Z)',
        html,
        flags=re.DOTALL,
    )
    if ref_match:
        wrapped = f'{ref_match.group(1)}<div class="references">{ref_match.group(2)}</div>'
        html = html[: ref_match.start()] + wrapped + html[ref_match.end() :]

    html = inject_table_colgroups(html)
    return html


def export_pdf(input_path: Path, output_path: Path) -> None:
    if not input_path.is_file():
        sys.exit(f"[report-pdf] ERROR: input Markdown file not found: {input_path}")

    md_text = input_path.read_text(encoding="utf-8")
    cover_md, body_md = split_cover_and_body(md_text)
    cover_html = build_cover_html(cover_md) if cover_md else ""
    body_html = enhance_body_html(body_md)

    full_html = f"""<!DOCTYPE html>
<html lang="pt-PT">
<head>
  <meta charset="utf-8">
  <title>AegisGuard — Relatório Técnico Evolutivo</title>
  <style>{CSS_STYLE}</style>
</head>
<body>
  {cover_html}
  <main>
    {body_html}
  </main>
</body>
</html>
"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    weasyprint.HTML(string=full_html, base_url=str(input_path.parent)).write_pdf(str(output_path))


def main() -> None:
    parser = argparse.ArgumentParser(description="Export AegisGuard Markdown report to A4 PDF.")
    parser.add_argument(
        "--input",
        type=Path,
        default=Path("docs/relatorio_aegisguard.md"),
        help="Input Markdown report path",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("docs/relatorio_aegisguard.pdf"),
        help="Output PDF path",
    )
    args = parser.parse_args()
    export_pdf(args.input, args.output)
    print(f"[report-pdf] Generated {args.output} ({args.output.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
