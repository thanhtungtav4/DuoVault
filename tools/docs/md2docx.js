// Usage: node md2docx.js input.md output.docx
const fs = require('fs');
const path = require('path');
const { marked } = require('/tmp/mdx-tools/node_modules/marked');
const d = require('/tmp/mdx-tools/node_modules/docx');
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, Table, TableRow, TableCell,
  WidthType, ShadingType, BorderStyle, LevelFormat, AlignmentType, ExternalHyperlink,
  Footer, PageNumber,
} = d;

const [, , inPath, outPath] = process.argv;
const md = fs.readFileSync(inPath, 'utf8');
const tokens = marked.lexer(md);

const FONT = 'Arial';
const MONO = 'Menlo';
const PAGE_W = 11906, MARGIN = 1134, CONTENT_W = PAGE_W - 2 * MARGIN;

function decode(s) {
  return s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

// inline tokens -> runs
function inline(toks, style = {}) {
  const out = [];
  for (const t of toks || []) {
    switch (t.type) {
      case 'strong': out.push(...inline(t.tokens, { ...style, bold: true })); break;
      case 'em': out.push(...inline(t.tokens, { ...style, italics: true })); break;
      case 'codespan':
        out.push(new TextRun({ text: decode(t.text), font: MONO, size: (style.size || 21) - 2, ...pick(style) })); break;
      case 'link':
        out.push(new ExternalHyperlink({ link: t.href, children: inline(t.tokens, { ...style, link: true }) })); break;
      case 'br': out.push(new TextRun({ text: '', break: 1 })); break;
      case 'text':
        if (t.tokens && t.tokens.length) out.push(...inline(t.tokens, style));
        else out.push(run(decode(t.text), style));
        break;
      case 'escape': out.push(run(decode(t.text), style)); break;
      case 'del': out.push(...inline(t.tokens, { ...style, strike: true })); break;
      default: out.push(run(decode(t.raw || t.text || ''), style));
    }
  }
  return out;
}
function pick(s) { const o = {}; if (s.bold) o.bold = true; if (s.italics) o.italics = true; return o; }
function run(text, style) {
  const o = { text, font: style.font || FONT, ...pick(style) };
  if (style.size) o.size = style.size;
  if (style.strike) o.strike = true;
  if (style.link) { o.color = '1F5FBF'; o.underline = {}; }
  if (style.color) o.color = style.color;
  return new TextRun(o);
}

let orderedInstance = 0;
const children = [];

function listBlock(list, level) {
  const inst = list.ordered ? ++orderedInstance : 0;
  for (const item of list.items) {
    let first = true;
    for (const t of item.tokens) {
      if (t.type === 'list') { listBlock(t, level + 1); continue; }
      if (t.type === 'space') continue;
      const runs = t.type === 'text' || t.type === 'paragraph' ? inline(t.tokens || [{ type: 'text', text: t.text }]) : inline([{ type: 'text', text: t.raw }]);
      if (first) {
        children.push(new Paragraph({
          children: runs,
          numbering: list.ordered ? { reference: 'ordered', level: Math.min(level, 2), instance: inst } : { reference: 'bullets', level: Math.min(level, 2) },
          spacing: { after: 60 },
        }));
        first = false;
      } else {
        children.push(new Paragraph({ children: runs, indent: { left: 720 * (level + 1) }, spacing: { after: 60 } }));
      }
    }
  }
}

function textLen(cell) { return (cell.text || '').length; }

function tableBlock(t) {
  const ncol = t.header.length;
  const lens = Array.from({ length: ncol }, (_, i) =>
    Math.max(textLen(t.header[i]), ...t.rows.map(r => textLen(r[i] || { text: '' }))));
  const weights = lens.map(l => Math.max(6, Math.min(l, 120)));
  const sum = weights.reduce((a, b) => a + b, 0);
  let widths = weights.map(w => Math.max(900, Math.round(CONTENT_W * w / sum)));
  const diff = CONTENT_W - widths.reduce((a, b) => a + b, 0);
  widths[widths.indexOf(Math.max(...widths))] += diff;
  const border = { style: BorderStyle.SINGLE, size: 4, color: 'B7BDC6' };
  const borders = { top: border, bottom: border, left: border, right: border };
  const mkCell = (cell, i, header) => new TableCell({
    width: { size: widths[i], type: WidthType.DXA },
    borders,
    shading: header ? { type: ShadingType.CLEAR, color: 'auto', fill: 'E8EDF3' } : undefined,
    margins: { top: 60, bottom: 60, left: 100, right: 100 },
    children: [new Paragraph({ children: inline(cell.tokens, header ? { bold: true, size: 19 } : { size: 19 }) })],
  });
  const rows = [new TableRow({ tableHeader: true, children: t.header.map((c, i) => mkCell(c, i, true)) })];
  for (const r of t.rows) rows.push(new TableRow({ children: r.map((c, i) => mkCell(c, i, false)) }));
  children.push(new Table({ width: { size: CONTENT_W, type: WidthType.DXA }, columnWidths: widths, rows }));
  children.push(new Paragraph({ children: [], spacing: { after: 120 } }));
}

const HL = [null, HeadingLevel.TITLE, HeadingLevel.HEADING_1, HeadingLevel.HEADING_2, HeadingLevel.HEADING_3, HeadingLevel.HEADING_4];

for (const t of tokens) {
  switch (t.type) {
    case 'heading':
      children.push(new Paragraph({ heading: HL[t.depth], children: inline(t.tokens) })); break;
    case 'paragraph':
      children.push(new Paragraph({ children: inline(t.tokens), spacing: { after: 120 } })); break;
    case 'list': listBlock(t, 0); break;
    case 'table': tableBlock(t); break;
    case 'code': {
      const lines = t.text.split('\n');
      lines.forEach((ln, i) => children.push(new Paragraph({
        children: [new TextRun({ text: ln || ' ', font: MONO, size: 16 })],
        shading: { type: ShadingType.CLEAR, color: 'auto', fill: 'F3F4F6' },
        spacing: { before: i === 0 ? 120 : 0, after: i === lines.length - 1 ? 120 : 0, line: 240 },
      })));
      break;
    }
    case 'hr':
      children.push(new Paragraph({ children: [], border: { bottom: { style: BorderStyle.SINGLE, size: 6, color: 'B7BDC6', space: 1 } }, spacing: { after: 120 } }));
      break;
    case 'blockquote':
      for (const b of t.tokens) if (b.tokens) children.push(new Paragraph({ children: inline(b.tokens, { italics: true }), indent: { left: 567 } }));
      break;
    case 'space': break;
    default:
      if (t.raw && t.raw.trim()) children.push(new Paragraph({ children: [run(t.raw.trim(), {})] }));
  }
}

const hstyle = (size, before, after) => ({ run: { font: FONT, size, bold: true, color: '1F2A37' }, paragraph: { spacing: { before, after }, keepNext: true } });
const doc = new Document({
  creator: 'Spec', title: path.basename(inPath, '.md'),
  styles: {
    default: {
      document: { run: { font: FONT, size: 21 }, paragraph: { spacing: { line: 276 } } },
      title: hstyle(36, 0, 200),
      heading1: hstyle(30, 360, 140),
      heading2: hstyle(26, 280, 120),
      heading3: hstyle(23, 220, 100),
      heading4: hstyle(21, 200, 80),
    },
  },
  numbering: {
    config: [
      { reference: 'bullets', levels: [0, 1, 2].map(l => ({ level: l, format: LevelFormat.BULLET, text: ['•', '◦', '▪'][l], alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 720 * (l + 1), hanging: 360 } } } })) },
      { reference: 'ordered', levels: [0, 1, 2].map(l => ({ level: l, format: [LevelFormat.DECIMAL, LevelFormat.LOWER_LETTER, LevelFormat.LOWER_ROMAN][l], text: `%${l + 1}.`, alignment: AlignmentType.LEFT, style: { paragraph: { indent: { left: 720 * (l + 1), hanging: 360 } } } })) },
    ],
  },
  sections: [{
    properties: { page: { size: { width: PAGE_W, height: 16838 }, margin: { top: MARGIN, bottom: MARGIN, left: MARGIN, right: MARGIN } } },
    footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.RIGHT, children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 18, color: '6B7280' })] })] }) },
    children,
  }],
});

Packer.toBuffer(doc).then(buf => { fs.writeFileSync(outPath, buf); console.log('wrote', outPath, buf.length, 'bytes,', children.length, 'blocks'); });
