#!/usr/bin/env python3
"""Constroi um .tex 'plano' (sem classe propria, sem macros do projecto) a
partir do projecto FCUP_thesis_layout_2026_EN, com numeros de seccao,
figura, tabela e citacao ja resolvidos a partir do main.aux.
O resultado destina-se ao pandoc -> .docx."""
import re, os, sys

ROOT = "/home/albertojf/caspar/FCUP_thesis_layout_2026_EN"
OUT  = sys.argv[1]

# ---------------------------------------------------------------- utilidades
def brace_group(s, i):
    """s[i] == '{'; devolve (conteudo, indice_a_seguir_ao_fecho)."""
    assert s[i] == '{', s[i:i+30]
    d, j = 0, i
    while j < len(s):
        if s[j] == '\\':
            j += 2; continue
        if s[j] == '{': d += 1
        elif s[j] == '}':
            d -= 1
            if d == 0:
                return s[i+1:j], j+1
        j += 1
    raise ValueError("chaveta sem fecho")

# ------------------------------------------------------------ labels do .aux
labels = {}   # key -> (numero, pagina)
aux = open(os.path.join(ROOT, "main.aux"), encoding="utf-8").read()
for m in re.finditer(r'\\newlabel\{', aux):
    key, k = brace_group(aux, m.end()-1)
    body, _ = brace_group(aux, k)
    num, k2 = brace_group(body, 0)
    page, _ = brace_group(body, k2)
    labels[key] = (num, page)
print(f"[i] {len(labels)} labels lidos do main.aux")

# -------------------------------------------------- numeros das referencias
refs = {}
bib = open(os.path.join(ROOT, "References.tex"), encoding="utf-8").read()
for n, m in enumerate(re.finditer(r'\\bibitem\{([^}]*)\}', bib), start=1):
    refs[m.group(1)] = n
print(f"[i] {len(refs)} entradas bibliograficas")

# ---------------------------------------------------------------- limpezas
def strip_comments(s):
    out = []
    for line in s.split('\n'):
        j, esc = 0, False
        cut = None
        while j < len(line):
            c = line[j]
            if esc: esc = False
            elif c == '\\': esc = True
            elif c == '%': cut = j; break
            j += 1
        out.append(line if cut is None else line[:cut])
    return '\n'.join(out)

def repl_cmd_1arg(s, name, fmt):
    """Substitui \\name{arg} por fmt.format(arg), respeitando chavetas."""
    out, i = [], 0
    pat = '\\' + name
    while True:
        j = s.find(pat, i)
        if j < 0:
            out.append(s[i:]); break
        k = j + len(pat)
        # nao apanhar \codeword quando se procura \code
        if k < len(s) and (s[k].isalpha() or s[k] == '*'):
            out.append(s[i:k]); i = k; continue
        while k < len(s) and s[k] in ' \n': k += 1
        if k < len(s) and s[k] == '[':          # argumento opcional, ex. \caption[curta]{longa}
            e = s.find(']', k)
            if e > 0:
                k = e + 1
                while k < len(s) and s[k] in ' \n': k += 1
        if k >= len(s) or s[k] != '{':
            out.append(s[i:j+len(pat)]); i = j + len(pat); continue
        arg, k2 = brace_group(s, k)
        out.append(s[i:j]); out.append(fmt(arg))
        i = k2
    return ''.join(out)

def resolve_ref(key):
    if key in labels: return labels[key][0]
    print(f"[!] \\ref sem label: {key}")
    return '??'

def resolve_cite(keys):
    ns = []
    for k in [x.strip() for x in keys.split(',')]:
        if k in refs: ns.append(refs[k])
        else: print(f"[!] \\cite desconhecida: {k}"); ns.append('?')
    return '[' + ', '.join(str(n) for n in ns) + ']'

# --------------------------------------------------- numeracao dos titulos
HEAD = re.compile(r'\\(chapter|section|subsection|subsubsection)\*?\s*\{')

def number_headings(s):
    out, i = [], 0
    while True:
        m = HEAD.search(s, i)
        if not m:
            out.append(s[i:]); break
        lvl = m.group(1)
        title, k = brace_group(s, m.end()-1)
        # procurar \label logo a seguir
        rest = s[k:]
        lm = re.match(r'\s*\\label\{([^}]*)\}', rest)
        num = None
        if lm and lm.group(1) in labels:
            num = labels[lm.group(1)][0]
        out.append(s[i:m.start()])
        prefix = (num + '\u00a0\u00a0') if num else ''
        out.append('\\%s*{%s%s}' % (lvl, prefix, title))
        i = k
    return ''.join(out)

# ------------------------------------------- numeracao de figuras e tabelas
def number_captions(s):
    """Prefixa cada \\caption com 'Figure N - ' ou 'Table N - ' conforme o
    ambiente onde vive, usando o \\label do proprio flutuante."""
    out, i = [], 0
    envpat = re.compile(r'\\begin\{(figure|table)\*?\}')
    while True:
        m = envpat.search(s, i)
        if not m:
            out.append(s[i:]); break
        kind = m.group(1)
        endtag = '\\end{%s}' % kind
        e = s.find(endtag, m.end())
        if e < 0:
            out.append(s[i:]); break
        block = s[m.end():e]
        lm = re.search(r'\\label\{([^}]*)\}', block)
        num = labels.get(lm.group(1), ('??',))[0] if lm else '??'
        word = 'Figure' if kind == 'figure' else 'Table'
        def cap(a, w=word, n=num):
            return '\\caption{%s %s - %s}' % (w, n, a)
        block = repl_cmd_1arg(block, 'caption', cap)
        out.append(s[i:m.end()]); out.append(block)
        i = e
    return ''.join(out)

# --------------------------------------------------------------- pipeline
def clean(s):
    s = strip_comments(s)
    s = number_headings(s)
    s = number_captions(s)
    # \captionof{table}{...} solto
    s = re.sub(r'\\captionof\{(figure|table)\}', r'\\caption', s)
    # referencias cruzadas
    s = repl_cmd_1arg(s, 'ref',     lambda a: resolve_ref(a))
    s = repl_cmd_1arg(s, 'autoref', lambda a: resolve_ref(a))
    s = repl_cmd_1arg(s, 'pageref', lambda a: labels.get(a, ('?', '?'))[1])
    s = repl_cmd_1arg(s, 'cite',    lambda a: resolve_cite(a))
    s = re.sub(r'\\cite\[[^\]]*\]\{([^}]*)\}', lambda m: resolve_cite(m.group(1)), s)
    # macros do projecto
    s = s.replace('\\caspar{}', 'CASPAR').replace('\\caspar', 'CASPAR')
    s = s.replace('\\cvm{}', 'CVM').replace('\\cvm', 'CVM')
    s = repl_cmd_1arg(s, 'code', lambda a: '\\texttt{%s}' % a)
    s = repl_cmd_1arg(s, 'unsure', lambda a: '')
    s = repl_cmd_1arg(s, 'label', lambda a: '')
    s = re.sub(r'\\verb\|([^|]*)\|', lambda m: '\\texttt{%s}' % m.group(1), s)
    s = re.sub(r'\\verb\+([^+]*)\+', lambda m: '\\texttt{%s}' % m.group(1), s)
    # multirow -> conteudo simples
    s = re.sub(r'\\multirow\{\d+\}\{[^}]*\}\s*', '', s)
    # colunas p{} com prefixo >{...}
    s = re.sub(r'>\{[^}]*\}', '', s)
    s = s.replace('\\arraybackslash', '')
    # espacamento / tamanhos irrelevantes em Word
    for c in ['allowbreak', 'small', 'footnotesize', 'scriptsize', 'normalsize',
              'centering', 'noindent', 'raggedright', 'hfill', 'clearpage',
              'newpage', 'FloatBarrier', 'bigskip', 'medskip', 'smallskip']:
        s = re.sub(r'\\%s\b\s*' % c, '', s)
    s = re.sub(r'\\vspace\*?\{[^}]*\}', '', s)
    s = re.sub(r'\\hspace\*?\{[^}]*\}', '', s)
    s = re.sub(r'\\setlength\{[^}]*\}\{[^}]*\}', '', s)
    s = s.replace('\\checkmark', '\\ensuremath{\\checkmark}')
    s = s.replace('\\LaTeX', 'LaTeX').replace('\\TeX', 'TeX')
    # posicionadores de flutuantes
    s = re.sub(r'(\\begin\{(?:figure|table)\*?\})\[[^\]]*\]', r'\1', s)
    # larguras relativas a \textwidth -> pandoc percebe
    s = s.replace('\\columnwidth', '\\textwidth').replace('\\linewidth', '\\textwidth')
    # figuras vectoriais (PDF) nao entram no Word: usar o PNG rasterizado
    s = s.replace('Figures/Rendered/apb_fig_distribuicao',
                  os.path.join(ROOT, 'Figures/Rendered/png/apb_fig_distribuicao.png'))
    return s

def read(rel):
    return clean(open(os.path.join(ROOT, rel), encoding="utf-8").read())

# ------------------------------------------------------------- bibliografia
def bibliography():
    body = strip_comments(bib)
    items = re.split(r'\\bibitem\{[^}]*\}', body)[1:]
    items[-1] = items[-1].split('\\end{thebibliography}')[0]
    out = ['\\chapter*{References}\n']
    for n, it in enumerate(items, start=1):
        t = ' '.join(it.split())
        t = re.sub(r'\\setlength\{[^}]*\}\{[^}]*\}', '', t).strip()
        out.append('\\noindent [%d]\u00a0\u00a0%s\n' % (n, t))
    return '\n'.join(out)

# ---------------------------------------------------------------- abreviaturas
def abbreviations():
    pre = open(os.path.join(ROOT, "precontent.tex"), encoding="utf-8").read()
    rows = re.findall(r'\\newacronym\{[^}]*\}\{([^}]*)\}\{([^}]*)\}', pre)
    out = ['\\chapter*{List of Abbreviations}\n',
           '\\begin{longtable}{p{0.18\\textwidth}p{0.78\\textwidth}}']
    for short, lng in rows:
        out.append('%s & %s \\\\' % (short, lng))
    out.append('\\end{longtable}\n')
    return '\n'.join(out)

# ----------------------------------------------------------- front matter
def frontmatter():
    pre = strip_comments(open(os.path.join(ROOT, "precontent.tex"),
                              encoding="utf-8").read())
    def env(name, idx=0):
        blocks = re.findall(r'\\begin\{%s\}(?:\[.*?\])?(.*?)\\end\{%s\}' % (name, name),
                            pre, re.S)
        return blocks[idx] if idx < len(blocks) else ''
    ded = env('dedicatory')
    ack = env('acknowledgements')
    res = env('abstract', 0)
    abs_ = env('abstract', 1)
    kw_pt, kw_en = re.findall(r'keywords=\{(.*?)\}\]', pre, re.S)[:2]
    res = re.sub(r'\\(begin|end)\{otherlanguage\}(\{[^}]*\})?', '', res)
    parts = []
    parts.append('\\chapter*{Dedication}\n' + ded.strip())
    parts.append('\\chapter*{Acknowledgements}\n' + ack.strip())
    parts.append('\\chapter*{Resumo}\n' + res.strip() +
                 '\n\n\\textbf{Palavras-chave:} ' + ' '.join(kw_pt.split()) + '.')
    parts.append('\\chapter*{Abstract}\n' + abs_.strip() +
                 '\n\n\\textbf{Keywords:} ' + ' '.join(kw_en.split()) + '.')
    return clean('\n\n'.join(parts))

# ------------------------------------------------------------------ montagem
PREAMBLE = r"""\documentclass[11pt]{book}
\usepackage{graphicx}
\usepackage{booktabs}
\usepackage{array}
\usepackage{longtable}
\usepackage{amsmath,amssymb}
\usepackage{listings}
\usepackage{csquotes}
\usepackage{subcaption}
\usepackage{wrapfig}
\begin{document}
"""

chunks = [PREAMBLE, frontmatter(), abbreviations()]
for f in ["Chapters/Ch1_Introduction.tex", "Chapters/Ch2_Background.tex",
          "Chapters/Ch3_RelatedWork.tex", "Chapters/Ch4_Method.tex",
          "Chapters/Ch5_Implementation.tex", "Chapters/Ch6_Evaluation.tex",
          "Chapters/Ch7_Conclusion.tex"]:
    chunks.append(read(f))
chunks.append(bibliography())
for f in ["Appendices/AppendixA_Coefficients.tex",
          "Appendices/AppendixB_KnowledgeBase.tex",
          "Appendices/AppendixC_Reproduction.tex",
          "Appendices/AppendixD_Implementation.tex",
          "Appendices/AppendixE_Prompts.tex"]:
    chunks.append(read(f))
chunks.append('\n\\end{document}\n')

doc = '\n\n'.join(chunks)
doc = re.sub(r'\n{3,}', '\n\n', doc)
open(OUT, 'w', encoding='utf-8').write(doc)
print(f"[ok] {OUT}: {len(doc.split())} palavras, {doc.count(chr(10))} linhas")
