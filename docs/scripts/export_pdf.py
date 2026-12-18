#!/usr/bin/env python3
"""Export docs/relatorio_aegisguard.md to an academic-style A4 PDF using WeasyPrint."""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import markdown
import weasyprint


ARCHITECTURE_SVG = """
<div class="diagram-box">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 440" width="100%" role="img" aria-label="Arquitetura global do AegisGuard">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#334155"/>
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
  <rect x="14" y="12" width="732" height="96" rx="8" fill="#f1f5f9" stroke="#94a3b8" stroke-width="1.2"/>
  <text x="26" y="30" class="grp-title">1. Cadeia de Proteção em Compilação (Fases 1 e 2 — Mini-Denuvo)</text>

  <rect x="28" y="42" width="146" height="52" rx="6" fill="#ffffff" stroke="#1b365d" stroke-width="1.3"/>
  <text x="101" y="64" text-anchor="middle" class="node-title">Código-Fonte C++20</text>
  <text x="101" y="79" text-anchor="middle" class="node-sub">target-app/client</text>

  <rect x="206" y="42" width="154" height="52" rx="6" fill="#ffffff" stroke="#1b365d" stroke-width="1.3"/>
  <text x="283" y="64" text-anchor="middle" class="node-title">Pass LLVM 18</text>
  <text x="283" y="79" text-anchor="middle" class="node-sub">CFF + Cifra de Strings</text>

  <rect x="392" y="42" width="154" height="52" rx="6" fill="#ffffff" stroke="#1b365d" stroke-width="1.3"/>
  <text x="469" y="64" text-anchor="middle" class="node-title">VM de Bytecode</text>
  <text x="469" y="79" text-anchor="middle" class="node-sub">18 Opcodes Aleatórios</text>

  <rect x="578" y="42" width="154" height="52" rx="6" fill="#e0ecff" stroke="#1b365d" stroke-width="1.5"/>
  <text x="655" y="64" text-anchor="middle" class="node-title">Binário Protegido</text>
  <text x="655" y="79" text-anchor="middle" class="node-sub">ELF + VM + Selo SHA-256</text>

  <line x1="174" y1="68" x2="204" y2="68" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>
  <line x1="360" y1="68" x2="390" y2="68" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>
  <line x1="546" y1="68" x2="576" y2="68" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>

  <!-- Group 2: Isolated Linux VM -->
  <rect x="14" y="130" width="490" height="196" rx="8" fill="#f8fafc" stroke="#64748b" stroke-width="1.2"/>
  <text x="26" y="148" class="grp-title">2. Máquina Virtual Linux Isolada (Ring 3 + Ring 0 — Lima Ubuntu 24.04)</text>

  <!-- Ring 3 Process -->
  <rect x="30" y="164" width="210" height="62" rx="6" fill="#ecfdf5" stroke="#0f766e" stroke-width="1.5"/>
  <text x="135" y="185" text-anchor="middle" class="node-title">Processo Protegido (Ring 3)</text>
  <text x="135" y="200" text-anchor="middle" class="node-sub">runtime-guard: SHA-256 de .text,</text>
  <text x="135" y="213" text-anchor="middle" class="node-sub">breakpoints 0xCC, GOT/LD_PRELOAD</text>

  <!-- Ring 0 Kernel Guard -->
  <rect x="30" y="254" width="210" height="58" rx="6" fill="#eff6ff" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="135" y="275" text-anchor="middle" class="node-title">Guarda de Kernel (Ring 0)</text>
  <text x="135" y="290" text-anchor="middle" class="node-sub">eBPF LSM (Rust/Aya) + LKM (/dev/aegis)</text>
  <text x="135" y="303" text-anchor="middle" class="node-sub">RingBuf + Maple Tree VMA</text>

  <!-- External Red Team -->
  <rect x="292" y="254" width="196" height="58" rx="6" fill="#fef2f2" stroke="#b91c1c" stroke-width="1.4"/>
  <text x="390" y="275" text-anchor="middle" class="node-title">Processos Externos / Red Team</text>
  <text x="390" y="290" text-anchor="middle" class="node-sub">mem-reader, gdb -p, SIGSTOP,</text>
  <text x="390" y="303" text-anchor="middle" class="node-sub">process_vm_readv (EPERM)</text>

  <!-- Arrows inside VM -->
  <path d="M 655 94 L 655 118 L 135 118 L 135 162" fill="none" stroke="#334155" stroke-width="1.4" marker-end="url(#arrow)"/>
  <line x1="135" y1="226" x2="135" y2="252" stroke="#334155" stroke-width="1.3" marker-start="url(#arrow)" marker-end="url(#arrow)"/>
  <text x="143" y="243" class="edge-lbl">Socket Unix / /dev/aegis (Telemetria)</text>

  <line x1="240" y1="283" x2="290" y2="283" stroke="#b91c1c" stroke-width="1.5" marker-end="url(#arrow)"/>
  <text x="265" y="274" text-anchor="middle" class="edge-lbl" style="fill:#991b1b;font-weight:700;">Bloqueia</text>

  <!-- Group 3: Out of Band QEMU Lab -->
  <rect x="520" y="130" width="226" height="196" rx="8" fill="#fffbeb" stroke="#d97706" stroke-width="1.2" stroke-dasharray="5 3"/>
  <text x="532" y="148" class="grp-title" style="fill:#92400e;">3. Lab Fora de Banda (Fase 7)</text>

  <rect x="536" y="176" width="194" height="82" rx="6" fill="#ffffff" stroke="#b45309" stroke-width="1.3"/>
  <text x="633" y="198" text-anchor="middle" class="node-title" style="fill:#78350f;">DMA Físico e Hipervisor</text>
  <text x="633" y="214" text-anchor="middle" class="node-sub">Leitura RAM fora do Ring 0</text>
  <text x="633" y="228" text-anchor="middle" class="node-sub">Anel Ring -1 (QEMU/KVM)</text>
  <text x="633" y="242" text-anchor="middle" class="node-sub">Sinais: IOMMU, CPUID, RDTSC</text>

  <line x1="536" y1="217" x2="506" y2="217" stroke="#b45309" stroke-width="1.4" stroke-dasharray="4 3" marker-end="url(#arrow-dashed)"/>
  <text x="633" y="284" text-anchor="middle" class="edge-warn">Fronteira onde Ring 0 não basta</text>
  <text x="633" y="298" text-anchor="middle" class="node-sub">Compensação: autoridade no servidor</text>

  <!-- Group 4: Authoritative Server -->
  <rect x="14" y="348" width="732" height="78" rx="8" fill="#f1f5f9" stroke="#1b365d" stroke-width="1.4"/>
  <text x="26" y="366" class="grp-title">4. Servidor Autoritativo e Verificador de Atestação (Rust + Tokio)</text>

  <rect x="170" y="376" width="420" height="38" rx="6" fill="#1b365d"/>
  <text x="380" y="393" text-anchor="middle" class="node-title" style="fill:#ffffff;">target-app/server — Estado do Jogo + Atestação Criptográfica</text>
  <text x="380" y="406" text-anchor="middle" class="node-sub" style="fill:#dbeafe;">Validação de integridade, nonces únicos e lista branca de hashes .text</text>

  <path d="M 80 312 L 80 395 L 168 395" fill="none" stroke="#1b365d" stroke-width="1.5" marker-start="url(#arrow)" marker-end="url(#arrow)"/>
  <text x="88" y="340" class="edge-lbl" style="font-weight:600;">TCP + Desafio Assinado</text>
</svg>
</div>
"""


CSS_STYLE = """
@page {
    size: A4;
    margin: 2.4cm 1.9cm 2.4cm 1.9cm;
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
    margin: 2.4cm 2.1cm 2.2cm 2.1cm;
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
    line-height: 1.52;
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
    min-height: 24.4cm;
    text-align: left;
}

.cover-top {
    border-top: 5pt solid #1b365d;
    padding-top: 18pt;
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
    margin: 0 0 36pt 0;
}

.cover-title {
    font-size: 24pt;
    line-height: 1.2;
    font-weight: 700;
    color: #0f172a;
    margin: 0 0 12pt 0;
}

.cover-subtitle {
    font-size: 12pt;
    line-height: 1.4;
    color: #1b365d;
    font-weight: 600;
    margin: 0 0 28pt 0;
}

.cover-meta {
    background: #f8fafc;
    border-left: 3.5pt solid #1b365d;
    padding: 12pt 14pt;
    margin: 10pt 0 26pt 0;
    font-size: 9.8pt;
    line-height: 1.65;
}

.cover-meta p {
    margin: 2pt 0;
}

.cover-versions h3 {
    font-size: 10pt;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #1b365d;
    margin: 0 0 8pt 0;
}

.cover-footer {
    border-top: 0.8pt solid #cbd5e1;
    padding-top: 10pt;
    font-size: 9.5pt;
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
    margin-top: 22pt;
    margin-bottom: 10pt;
    break-after: avoid;
    text-align: left;
}

h2.page-break-before {
    page-break-before: always;
    margin-top: 0;
}

h3 {
    font-size: 11.8pt;
    color: #0f172a;
    margin-top: 16pt;
    margin-bottom: 6pt;
    break-after: avoid;
    text-align: left;
}

h4 {
    font-size: 10pt;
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
    orphans: 4;
    widows: 4;
    break-inside: avoid;
}

ul, ol {
    margin: 4pt 0 9pt 0;
    padding-left: 18pt;
}

li {
    margin-bottom: 4pt;
    orphans: 3;
    widows: 3;
    break-inside: avoid;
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
}

code {
    font-family: "Liberation Mono", "DejaVu Sans Mono", monospace;
    font-size: 8.6pt;
    background: #f1f5f9;
    color: #0f172a;
    padding: 1pt 3pt;
    border-radius: 2.5pt;
    overflow-wrap: anywhere;
}

pre {
    background: #f8fafc;
    border: 0.7pt solid #cbd5e1;
    border-radius: 4pt;
    padding: 8pt 10pt;
    overflow-x: auto;
    font-size: 8.4pt;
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
    border-collapse: collapse;
    margin: 10pt 0 13pt 0;
    font-size: 8.8pt;
    line-height: 1.38;
    text-align: left;
    table-layout: auto;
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
    padding: 6pt 7pt;
    border: 0.6pt solid #1b365d;
    vertical-align: bottom;
}

td {
    padding: 5.5pt 7pt;
    border: 0.6pt solid #cbd5e1;
    vertical-align: top;
    overflow-wrap: break-word;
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

p.caption, p em:only-child {
    font-size: 8.8pt;
    color: #475569;
    text-align: center;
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
    margin: 0 0 4.5pt 0;
    line-height: 1.45;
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


def split_cover_and_body(md_text: str) -> tuple[str, str]:
    """Split front-matter cover block (before '## Resumo') from main document."""
    marker = "\n## Resumo\n"
    idx = md_text.find(marker)
    if idx == -1:
        return "", md_text
    cover_md = md_text[:idx].strip()
    body_md = md_text[idx + 1 :].strip()
    # Remove trailing horizontal rule from cover section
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
            continue
        if stripped.startswith("# "):
            title = stripped[2:].strip()
        elif stripped.startswith("|"):
            in_table = True
            table_lines.append(line)
        elif in_table:
            table_lines.append(line)
        elif not subtitle and stripped.startswith("**Relatório"):
            subtitle = stripped.strip("*").strip()
        elif stripped.startswith("**"):
            meta_lines.append(stripped)

    md_ext = ["tables"]
    meta_html = "\n".join(
        f"<p>{markdown.markdown(line, extensions=md_ext)[3:-4]}</p>"
        for line in meta_lines
    )
    table_html = markdown.markdown("\n".join(table_lines), extensions=md_ext) if table_lines else ""

    return f"""
    <section class="cover-page">
      <div class="cover-top">
        <p class="cover-kicker">Relatório Técnico de Engenharia de Segurança</p>
        <p class="cover-area">Tecnologias Digitais e Segurança da Informação</p>
        <h1 class="cover-title">{title}</h1>
        <p class="cover-subtitle">{subtitle}</p>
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
    # Replace Mermaid fenced block with crisp vector SVG
    body_md = re.sub(
        r"```mermaid\s*\n.*?```",
        "\nAEGIS_DIAGRAM_PLACEHOLDER\n",
        body_md,
        flags=re.DOTALL,
    )
    # Remove redundant top-level horizontal rules between sections (h2 borders separate sections cleanly)
    body_md = re.sub(r"\n---\n", "\n\n", body_md)

    html = markdown.markdown(
        body_md,
        extensions=["tables", "fenced_code", "sane_lists"],
    )

    html = html.replace("<p>AEGIS_DIAGRAM_PLACEHOLDER</p>", ARCHITECTURE_SVG)

    # Add semantic classes to dual-audience subheadings
    html = re.sub(
        r"<h4>(Explicação simples[^<]*)</h4>",
        r'<h4 class="layer-simple">\1</h4>',
        html,
    )
    html = re.sub(
        r"<h4>(Detalhe técnico[^<]*)</h4>",
        r'<h4 class="layer-tech">\1</h4>',
        html,
    )
    html = re.sub(
        r"<h4>(Validação experimental[^<]*)</h4>",
        r'<h4 class="layer-val">\1</h4>',
        html,
    )

    # Force clean page breaks for major structural sections
    for section_title in [
        "Acrónimos e Abreviaturas",
        "Índice",
        "1. Introdução",
        "9. Limitações atuais e fronteiras de confiança",
        "10. Conclusões preliminares",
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
        return f"<{tag}{attrs} id=\"{hid}\">{title}</{tag}>"

    html = re.sub(r"<(h[23])([^>]*)>(.*?)</\1>", add_heading_id, html)

    toc_items_html = "\n".join(
        f'<li class="toc-item toc-{tag}"><a href="#{hid}">{title}</a></li>'
        for tag, hid, title in toc_entries
    )
    toc_nav = f'<nav class="toc"><ul class="toc-list">\n{toc_items_html}\n</ul></nav>'

    # Replace the static markdown Índice body (between Índice heading and next h2)
    html = re.sub(
        r'(<h2[^>]*>Índice</h2>)(.*?)(?=<h2[^>]*>)',
        rf"\1\n{toc_nav}\n",
        html,
        count=1,
        flags=re.DOTALL,
    )

    # Wrap Referências items for hanging indent (until next h2 or end of document)
    ref_match = re.search(
        r'(<h2[^>]*>Referências</h2>)(.*?)(?=<h2[^>]*>|\Z)',
        html,
        flags=re.DOTALL,
    )
    if ref_match:
        wrapped = f'{ref_match.group(1)}<div class="references">{ref_match.group(2)}</div>'
        html = html[: ref_match.start()] + wrapped + html[ref_match.end() :]

    return html


def export_pdf(input_path: Path, output_path: Path) -> None:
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
