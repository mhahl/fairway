/**
 * Fairway Web Console — CodeMirror 6 YAML Editor with live AST highlighting,
 * js-yaml diagnostics, Sigaint v3.0 theme sync, and transparent textarea binding.
 */

import { EditorState, Compartment } from '@codemirror/state';
import {
  EditorView,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  drawSelection,
  Decoration,
} from '@codemirror/view';
import {
  defaultHighlightStyle,
  syntaxHighlighting,
  HighlightStyle,
  indentOnInput,
  indentUnit,
  bracketMatching,
  foldGutter,
  foldKeymap,
} from '@codemirror/language';
import {
  defaultKeymap,
  history,
  historyKeymap,
  indentWithTab,
  toggleComment,
} from '@codemirror/commands';
import { searchKeymap, highlightSelectionMatches } from '@codemirror/search';
import { closeBrackets, closeBracketsKeymap } from '@codemirror/autocomplete';
import { linter, lintGutter, lintKeymap } from '@codemirror/lint';
import { yaml } from '@codemirror/lang-yaml';
import { tags } from '@lezer/highlight';
import * as jsyaml from 'js-yaml';

const EDITORS = new WeakMap();
const ACTIVE_RECORDS = new Set();

function isDarkTheme() {
  const t = document.documentElement.getAttribute('data-theme');
  return t !== 'sigaint-light' && t !== 'sigaint-light-hc';
}

function buildSyntaxStyle(dark) {
  if (dark) {
    return HighlightStyle.define([
      { tag: tags.propertyName, color: '#58A6FF', fontWeight: '500' },
      { tag: tags.string, color: '#3FB950' },
      { tag: [tags.number, tags.float, tags.integer], color: '#22D3EE' },
      { tag: [tags.bool, tags.atom, tags.null], color: '#A371F7', fontWeight: '600' },
      { tag: tags.comment, color: '#6B7E96', fontStyle: 'italic' },
      { tag: [tags.meta, tags.documentMeta], color: '#22D3EE', fontWeight: '600' },
      { tag: [tags.labelName, tags.special(tags.string)], color: '#67E8F9' },
      { tag: tags.punctuation, color: '#8B9BB0' },
      { tag: tags.invalid, color: '#F85149', textDecoration: 'underline wavy' },
    ]);
  }
  return HighlightStyle.define([
    { tag: tags.propertyName, color: '#0B63CE', fontWeight: '600' },
    { tag: tags.string, color: '#157347' },
    { tag: [tags.number, tags.float, tags.integer], color: '#0E7490' },
    { tag: [tags.bool, tags.atom, tags.null], color: '#6D42C7', fontWeight: '600' },
    { tag: tags.comment, color: '#526071', fontStyle: 'italic' },
    { tag: [tags.meta, tags.documentMeta], color: '#0E7490', fontWeight: '600' },
    { tag: [tags.labelName, tags.special(tags.string)], color: '#0E7490' },
    { tag: tags.punctuation, color: '#526071' },
    { tag: tags.invalid, color: '#C81E32', textDecoration: 'underline wavy' },
  ]);
}

function buildEditorTheme(dark, heightMode) {
  const heightRule =
    heightMode === 'tall'
      ? { minHeight: '420px', maxHeight: '70vh' }
      : { minHeight: '260px', maxHeight: '52vh' };

  return EditorView.theme(
    {
      '&': {
        backgroundColor: dark ? 'var(--color-neutral)' : 'var(--color-base-100)',
        color: 'var(--color-base-content)',
        fontSize: '12px',
        fontFamily:
          "var(--font-mono, 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace)",
        fontVariantNumeric: 'tabular-nums',
        ...heightRule,
      },
      '.cm-scroller': {
        overflow: 'auto',
        lineHeight: '1.55',
        fontFamily: 'inherit',
      },
      '.cm-content': {
        padding: '10px 0',
        caretColor: 'var(--color-primary)',
      },
      '.cm-line': {
        padding: '0 10px 0 6px',
      },
      '.cm-gutters': {
        backgroundColor: 'var(--color-base-200)',
        color: dark ? '#6B7E96' : '#526071',
        borderRight: '1px solid var(--color-base-300)',
        userSelect: 'none',
      },
      '.cm-activeLineGutter': {
        backgroundColor: dark ? 'rgba(88, 166, 255, 0.14)' : 'rgba(11, 99, 206, 0.08)',
        color: 'var(--color-base-content)',
      },
      '.cm-activeLine': {
        backgroundColor: dark ? 'rgba(88, 166, 255, 0.08)' : 'rgba(11, 99, 206, 0.06)',
      },
      '.cm-selectionBackground, &.cm-focused .cm-selectionBackground, ::selection': {
        backgroundColor: dark ? '#1A3A5C !important' : '#D9ECFF !important',
      },
      '.cm-cursor, .cm-dropCursor': {
        borderLeftColor: 'var(--color-primary)',
        borderLeftWidth: '2px',
      },
      '&.cm-focused': {
        outline: 'none',
      },
      '.cm-foldGutter .cm-gutterElement': {
        padding: '0 4px',
        cursor: 'pointer',
      },
      '.cm-panels': {
        backgroundColor: 'var(--color-base-200)',
        color: 'var(--color-base-content)',
        borderBottom: '1px solid var(--color-base-300)',
      },
      '.cm-search': {
        padding: '6px 10px',
        fontSize: '12px',
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        gap: '6px',
      },
      '.cm-textfield': {
        backgroundColor: 'var(--color-base-100)',
        color: 'var(--color-base-content)',
        border: '1px solid var(--color-base-300)',
        borderRadius: '6px',
        padding: '2px 8px',
        fontSize: '12px',
      },
      '.cm-button': {
        backgroundImage: 'none',
        backgroundColor: 'var(--color-base-100)',
        color: 'var(--color-base-content)',
        border: '1px solid var(--color-base-300)',
        borderRadius: '6px',
        padding: '2px 8px',
        cursor: 'pointer',
      },
      '.cm-button:hover': {
        borderColor: 'var(--color-primary)',
      },
      '.cm-tooltip': {
        backgroundColor: 'var(--color-base-100)',
        color: 'var(--color-base-content)',
        border: '1px solid var(--color-base-300)',
        borderRadius: '8px',
        boxShadow: '0 8px 24px rgba(0, 0, 0, 0.2)',
      },
      '.cm-diagnostic-error': {
        borderLeft: '3px solid var(--color-error)',
        padding: '4px 8px',
        fontSize: '11px',
      },
    },
    { dark }
  );
}

function lintYamlDocument(docText) {
  if (!docText || !docText.trim()) return [];
  try {
    jsyaml.loadAll(docText, () => {});
    return [];
  } catch (err) {
    const mark = err && err.mark ? err.mark : null;
    const rawReason = (err && (err.reason || err.message)) || 'Invalid YAML syntax';
    const message = String(rawReason).split('\n')[0];
    return [{ mark, message }];
  }
}

function updateStatusBar(rec) {
  const { view, cursorEl, wrapEl, lintEl, lastDiag } = rec;
  const head = view.state.selection.main.head;
  const line = view.state.doc.lineAt(head);
  const col = head - line.from + 1;
  cursorEl.textContent = `Ln ${line.number}, Col ${col}`;
  wrapEl.textContent = rec.wrapped ? 'Wrap' : 'Scroll';

  if (lastDiag && lastDiag.length > 0) {
    const first = lastDiag[0];
    lintEl.className =
      'inline-flex items-center gap-1.5 text-error font-medium cursor-pointer hover:underline';
    lintEl.textContent = `1 syntax error (Ln ${first.line})`;
    lintEl.title = first.message;
  } else {
    lintEl.className = 'inline-flex items-center gap-1.5 text-success/85';
    lintEl.textContent = 'Valid YAML';
    lintEl.title = 'Client-side YAML syntax check passed';
  }
}

function enhanceTextarea(textarea) {
  if (!textarea || EDITORS.has(textarea)) {
    const existing = EDITORS.get(textarea);
    if (existing) existing.view.requestMeasure();
    return existing || null;
  }

  const heightMode = textarea.dataset.yamlHeight === 'tall' ? 'tall' : 'modal';
  const themeComp = new Compartment();
  const wrapComp = new Compartment();

  const shell = document.createElement('div');
  shell.className = 'fw-yaml-editor rounded-box border border-base-300 focus-within:border-primary transition-colors overflow-hidden bg-base-100';

  const host = document.createElement('div');
  host.className = 'fw-yaml-cm-host';
  shell.appendChild(host);

  const statusBar = document.createElement('div');
  statusBar.className =
    'fw-yaml-status px-3 py-1.5 bg-base-200 border-t border-base-300 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-base-content/65';

  const leftGroup = document.createElement('div');
  leftGroup.className = 'flex items-center gap-3';

  const cursorEl = document.createElement('span');
  cursorEl.className = 'tabular-nums text-base-content/75';
  cursorEl.textContent = 'Ln 1, Col 1';

  const indentEl = document.createElement('span');
  indentEl.textContent = 'Spaces: 2';

  const wrapBtn = document.createElement('button');
  wrapBtn.type = 'button';
  wrapBtn.className = 'hover:text-base-content cursor-pointer';
  wrapBtn.title = 'Toggle line wrapping (Alt+Z)';
  wrapBtn.setAttribute('aria-label', 'Toggle line wrapping');
  wrapBtn.textContent = 'Scroll';

  leftGroup.appendChild(cursorEl);
  leftGroup.appendChild(indentEl);
  leftGroup.appendChild(wrapBtn);

  const rightGroup = document.createElement('div');
  rightGroup.className = 'flex items-center gap-3';

  const hintEl = document.createElement('span');
  hintEl.className = 'hidden sm:inline text-base-content/45';
  hintEl.textContent = 'Ctrl+F search · Ctrl+/ comment · Alt+Z wrap';

  const lintBtn = document.createElement('button');
  lintBtn.type = 'button';
  lintBtn.className = 'inline-flex items-center gap-1.5 text-success/85';
  lintBtn.setAttribute('aria-label', 'YAML syntax status');
  lintBtn.textContent = 'Valid YAML';

  rightGroup.appendChild(hintEl);
  rightGroup.appendChild(lintBtn);

  statusBar.appendChild(leftGroup);
  statusBar.appendChild(rightGroup);
  shell.appendChild(statusBar);

  textarea.classList.add('hidden');
  textarea.parentNode.insertBefore(shell, textarea.nextSibling);

  const rec = {
    textarea,
    shell,
    view: null,
    themeComp,
    wrapComp,
    heightMode,
    wrapped: false,
    cursorEl,
    wrapEl: wrapBtn,
    lintEl: lintBtn,
    lastDiag: [],
    resizeObs: null,
  };

  function toggleWrap() {
    rec.wrapped = !rec.wrapped;
    rec.view.dispatch({
      effects: wrapComp.reconfigure(rec.wrapped ? EditorView.lineWrapping : []),
    });
    updateStatusBar(rec);
    return true;
  }

  wrapBtn.addEventListener('click', () => {
    toggleWrap();
    rec.view.focus();
  });

  lintBtn.addEventListener('click', () => {
    if (rec.lastDiag && rec.lastDiag.length > 0) {
      focusLine(textarea, rec.lastDiag[0].line, rec.lastDiag[0].col);
    }
  });

  const yamlLinter = linter(
    (view) => {
      const doc = view.state.doc;
      const issues = lintYamlDocument(doc.toString());
      if (!issues.length) {
        rec.lastDiag = [];
        updateStatusBar(rec);
        return [];
      }
      const diags = issues.map((iss) => {
        const lineNum = iss.mark
          ? Math.min(doc.lines, Math.max(1, (iss.mark.line || 0) + 1))
          : 1;
        const lineObj = doc.line(lineNum);
        const colOffset = iss.mark ? Math.max(0, Math.min(lineObj.length, iss.mark.column || 0)) : 0;
        const from = Math.min(doc.length, lineObj.from + colOffset);
        const to = Math.min(doc.length, Math.max(from + 1, Math.min(lineObj.to, from + 1)));
        return {
          from,
          to,
          line: lineNum,
          col: colOffset + 1,
          severity: 'error',
          message: iss.message,
        };
      });
      rec.lastDiag = diags.map((d) => ({ line: d.line, col: d.col, message: d.message }));
      updateStatusBar(rec);
      return diags.map(({ from, to, severity, message }) => ({ from, to, severity, message }));
    },
    { delay: 220 }
  );

  const dark = isDarkTheme();
  const state = EditorState.create({
    doc: textarea.value || '',
    extensions: [
      lineNumbers(),
      highlightActiveLineGutter(),
      highlightSpecialChars(),
      history(),
      foldGutter(),
      drawSelection(),
      EditorState.allowMultipleSelections.of(true),
      indentOnInput(),
      indentUnit.of('  '),
      EditorState.tabSize.of(2),
      bracketMatching(),
      closeBrackets(),
      highlightActiveLine(),
      highlightSelectionMatches(),
      yaml(),
      yamlLinter,
      lintGutter(),
      wrapComp.of([]),
      themeComp.of([
        buildEditorTheme(dark, heightMode),
        syntaxHighlighting(buildSyntaxStyle(dark), { fallback: true }),
        syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
      ]),
      keymap.of([
        { key: 'Alt-z', run: toggleWrap },
        { key: 'Mod-/', run: toggleComment },
        ...closeBracketsKeymap,
        ...defaultKeymap,
        ...searchKeymap,
        ...historyKeymap,
        ...foldKeymap,
        ...lintKeymap,
        indentWithTab,
      ]),
      EditorView.updateListener.of((update) => {
        if (update.docChanged) {
          const nextText = update.state.doc.toString();
          if (textarea.value !== nextText) {
            textarea.value = nextText;
          }
        }
        if (update.selectionSet || update.docChanged) {
          updateStatusBar(rec);
        }
      }),
    ],
  });

  const view = new EditorView({ state, parent: host });
  rec.view = view;
  textarea.__fwYamlEditor = rec;
  EDITORS.set(textarea, rec);
  ACTIVE_RECORDS.add(rec);
  updateStatusBar(rec);

  if (typeof ResizeObserver !== 'undefined') {
    let wasZero = shell.offsetWidth === 0;
    rec.resizeObs = new ResizeObserver(() => {
      const w = shell.offsetWidth;
      if (w > 0 && wasZero) {
        view.requestMeasure();
      }
      wasZero = w === 0;
    });
    rec.resizeObs.observe(shell);
  }

  return rec;
}

function pruneDisconnected() {
  for (const rec of ACTIVE_RECORDS) {
    if (!rec.textarea || !rec.textarea.isConnected) {
      if (rec.resizeObs) rec.resizeObs.disconnect();
      if (rec.view) rec.view.destroy();
      ACTIVE_RECORDS.delete(rec);
    }
  }
}

function resolveTextarea(target) {
  if (!target) return null;
  if (typeof target === 'string') return document.querySelector(target);
  return target;
}

function enhanceAll(root) {
  pruneDisconnected();
  const scope = root && root.querySelectorAll ? root : document;
  scope.querySelectorAll('textarea[data-yaml-editor]').forEach((ta) => {
    enhanceTextarea(ta);
  });
}

function syncFromTextarea(target) {
  const ta = resolveTextarea(target);
  if (!ta) return;
  const rec = EDITORS.get(ta) || enhanceTextarea(ta);
  if (!rec || !rec.view) return;
  const next = ta.value || '';
  const curr = rec.view.state.doc.toString();
  if (next !== curr) {
    rec.view.dispatch({
      changes: { from: 0, to: curr.length, insert: next },
    });
  }
  rec.view.requestMeasure();
}

function focusLine(target, lineNum, colNum) {
  const ta = resolveTextarea(target);
  if (!ta) return;
  const rec = EDITORS.get(ta) || enhanceTextarea(ta);
  if (!rec || !rec.view) return;
  const doc = rec.view.state.doc;
  const clampedLine = Math.min(doc.lines, Math.max(1, Number(lineNum) || 1));
  const line = doc.line(clampedLine);
  const clampedCol = Math.min(line.length, Math.max(0, (Number(colNum) || 1) - 1));
  const pos = Math.min(doc.length, line.from + clampedCol);
  rec.view.dispatch({
    selection: { anchor: pos, head: pos },
    effects: EditorView.scrollIntoView(pos, { y: 'center' }),
  });
  rec.view.focus();
}

function focusClosest(fromEl, lineNum, colNum) {
  if (!fromEl) return;
  const form = fromEl.closest ? fromEl.closest('form') : null;
  const scope = form || fromEl.parentElement || document;
  const ta =
    (form && form.querySelector('textarea[data-yaml-editor]')) ||
    scope.querySelector('textarea[data-yaml-editor]') ||
    document.querySelector('textarea[data-yaml-editor]');
  if (ta) {
    focusLine(ta, lineNum, colNum);
  }
}

window.addEventListener('fairway-theme-changed', () => {
  pruneDisconnected();
  const dark = isDarkTheme();
  const style = buildSyntaxStyle(dark);
  for (const rec of ACTIVE_RECORDS) {
    if (!rec.view) continue;
    rec.view.dispatch({
      effects: rec.themeComp.reconfigure([
        buildEditorTheme(dark, rec.heightMode),
        syntaxHighlighting(style, { fallback: true }),
        syntaxHighlighting(defaultHighlightStyle, { fallback: true }),
      ]),
    });
  }
});

window.FairwayYamlEditor = {
  enhanceAll,
  syncFromTextarea,
  focusLine,
  focusClosest,
};
