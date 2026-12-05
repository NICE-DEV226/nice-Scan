// Package reportcss is the single source of truth for the visual
// language shared by every HTML report nice-Scan emits (client,
// technical, engagement). Before this package the same design tokens
// were copy-pasted into three renderers and drifted independently —
// a palette fix had to be made three times or not at all.
//
// Scope of the share: design tokens and document chrome (cover block,
// meta grid, section headings, footer, print rules). Component styles
// (findings, evidence, severity tiles…) stay in each renderer because
// the three documents legitimately differ in density and layout.
package reportcss

// Tokens is the :root custom-property block. --accent-soft is included
// for every report even though only the engagement report uses it — an
// unused variable costs nothing and keeps the token set identical.
const Tokens = `:root {
  --ink: #1c1a17;
  --ink-soft: #4a463f;
  --ink-faint: #8a857a;
  --rule: #d8d4c8;
  --paper: #fdfcf8;
  --accent: #8c2f1b;
  --accent-soft: #f6f4ee;
  --sev-critical: #8c2f1b;
  --sev-high: #a05a12;
  --sev-medium: #7a6210;
  --sev-low: #4d6b2f;
  --sev-info: #5c5648;
}`

// Base is the shared document chrome: resets, serif headings, the
// cover block, the meta grid, section headings, footer, and print
// rules. Renderers keep their own body rule (max-width and padding
// differ per document) and their own component styles.
const Base = `
* { box-sizing: border-box; }
html { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
h1, h2, h3 { font-family: Georgia, "Times New Roman", serif; font-weight: 600; }
h2 {
  font-size: 15px; margin: 36px 0 4px; padding-bottom: 8px;
  border-bottom: 2px solid var(--ink);
}
h2 .count { color: var(--ink-faint); font-family: Georgia, serif;
  font-size: 12px; letter-spacing: .1em; margin-left: 8px; }
.sub { color: var(--ink-faint); font-size: 11px; letter-spacing: .05em;
       text-transform: uppercase; }

/* Cover block */
.cover { border-top: 5px solid var(--accent); padding-top: 16px; margin-bottom: 10px; }
.cover .doc-kind { color: var(--accent); font-size: 10.5px; font-weight: 700;
                   letter-spacing: .18em; text-transform: uppercase; }
.meta-grid {
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 1px;
  background: var(--rule); border: 1px solid var(--rule); margin-top: 20px;
}
.meta-grid > div { background: var(--paper); padding: 10px 12px; }
.meta-grid dt { font-size: 9.5px; text-transform: uppercase; letter-spacing: .1em;
                color: var(--ink-faint); margin-bottom: 2px; }
.meta-grid dd { margin: 0; font-size: 12.5px; font-weight: 600; }

.footer {
  margin-top: 44px; padding-top: 12px; border-top: 1px solid var(--rule);
  color: var(--ink-faint); font-size: 10.5px; text-align: center;
}

@page { margin: 16mm; }
@media print {
  body { padding: 0; max-width: none; font-size: 11px; }
  .finding, .chain, .cred, .endpoint, .cover, .meta-grid, table { page-break-inside: avoid; }
}
`
