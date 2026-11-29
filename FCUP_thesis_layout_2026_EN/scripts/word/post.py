#!/usr/bin/env python3
"""Pos-processa o .docx gerado pelo pandoc:
  1. copia a capa (2 paginas) do Word original;
  2. reposiciona o indice e acrescenta Lista de Tabelas / Figuras;
  3. move a legenda das tabelas para baixo da tabela;
  4. quebra de pagina antes de cada capitulo;
  5. define os estilos que o pandoc usa e o template nao tinha."""
import copy, re, shutil, sys, zipfile
from docx import Document
from docx.oxml import parse_xml
from docx.oxml.ns import qn, nsdecls

SRC  = sys.argv[1]
ORIG = sys.argv[2]
DST  = sys.argv[3]

W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'

def style_of(el):
    if not el.tag.endswith('}p'): return None
    pPr = el.find(qn('w:pPr'))
    if pPr is None: return None
    s = pPr.find(qn('w:pStyle'))
    return s.get(qn('w:val')) if s is not None else None

def text_of(el):
    return ''.join(n.text or '' for n in el.iter(qn('w:t')))

doc  = Document(SRC)
orig = Document(ORIG)
body = doc.element.body

# --------------------------------------------------- 3. legendas das tabelas
moved = 0
for tbl in list(body.findall(qn('w:tbl'))):
    prev = tbl.getprevious()
    if prev is not None and style_of(prev) == 'TableCaption':
        body.remove(prev)
        tbl.addnext(prev)
        moved += 1
print(f"[i] {moved} legendas de tabela movidas para baixo da tabela")

# ------------------------------------- 2. indice + listas de tabelas/figuras
def field_par(instr, style=None):
    sty = '<w:pPr><w:pStyle w:val="%s"/></w:pPr>' % style if style else ''
    return parse_xml(
        '<w:p %s>%s'
        '<w:r><w:fldChar w:fldCharType="begin" w:dirty="true"/></w:r>'
        '<w:r><w:instrText xml:space="preserve"> %s </w:instrText></w:r>'
        '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
        '<w:r><w:t xml:space="preserve">Right-click here and choose '
        '&#8220;Update Field&#8221; to build this list.</w:t></w:r>'
        '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>' % (W, sty, instr))

def heading(txt, style='Ttulo1'):
    return parse_xml('<w:p %s><w:pPr><w:pStyle w:val="%s"/>'
                     '<w:pageBreakBefore/></w:pPr>'
                     '<w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>'
                     % (W, style, txt))

sdt = body.find(qn('w:sdt'))          # o indice gerado pelo pandoc
assert sdt is not None, "indice do pandoc nao encontrado"
body.remove(sdt)

# ancora: o titulo "List of Abbreviations"
anchor = None
for el in body.iterchildren():
    if style_of(el) == 'Ttulo1' and text_of(el).strip() == 'List of Abbreviations':
        anchor = el; break
assert anchor is not None, "titulo 'List of Abbreviations' nao encontrado"

# forcar quebra de pagina no proprio indice
pPr = sdt.find('.//' + qn('w:p') + '/' + qn('w:pPr'))
anchor.addprevious(sdt)
lot_h = heading('List of Tables');  sdt.addnext(lot_h)
lot   = field_par(r'TOC \h \z \t "Table Caption,1"');  lot_h.addnext(lot)
lof_h = heading('List of Figures'); lot.addnext(lof_h)
lof   = field_par(r'TOC \h \z \t "Image Caption,1"');  lof_h.addnext(lof)
print("[i] indice reposicionado; listas de tabelas e figuras inseridas")

# ------------------------------------------------ 4. quebra antes de capitulo
n = 0
for el in body.iterchildren():
    if style_of(el) != 'Ttulo1': continue
    n += 1
    if n == 1: continue                      # a dedicatoria abre o documento
    pPr = el.find(qn('w:pPr'))
    if pPr.find(qn('w:pageBreakBefore')) is None:
        pPr.insert(0, parse_xml('<w:pageBreakBefore %s/>' % W))
print(f"[i] {n-1} quebras de pagina antes de capitulo")

# --------------------------------------------------------------- 1. a capa
for i in (1, 0):
    el = copy.deepcopy(orig.element.body[i])
    body.insert(0, el)
print("[i] capa (2 paginas) copiada do Word original")

doc.save(DST)

# ------------------------------------------------- 5. estilos em falta
NEW_STYLES = """
<w:style w:type="paragraph" w:customStyle="1" w:styleId="BodyText"><w:name w:val="Body Text"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr><w:jc w:val="both"/></w:pPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="FirstParagraph"><w:name w:val="First Paragraph"/><w:basedOn w:val="BodyText"/></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="Compact"><w:name w:val="Compact"/><w:basedOn w:val="Normal"/><w:pPr><w:spacing w:after="0"/><w:jc w:val="both"/></w:pPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="CaptionedFigure"><w:name w:val="Captioned Figure"/><w:basedOn w:val="Normal"/><w:next w:val="ImageCaption"/><w:pPr><w:keepNext/><w:spacing w:before="120" w:after="0"/><w:jc w:val="center"/></w:pPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="ImageCaption"><w:name w:val="Image Caption"/><w:basedOn w:val="Legenda"/><w:next w:val="BodyText"/><w:qFormat/><w:pPr><w:spacing w:before="60" w:after="240"/><w:jc w:val="center"/></w:pPr></w:style>
<w:style w:type="paragraph" w:customStyle="1" w:styleId="TableCaption"><w:name w:val="Table Caption"/><w:basedOn w:val="Legenda"/><w:next w:val="BodyText"/><w:qFormat/><w:pPr><w:spacing w:before="60" w:after="240"/><w:jc w:val="center"/></w:pPr></w:style>
<w:style w:type="character" w:customStyle="1" w:styleId="VerbatimChar"><w:name w:val="Verbatim Char"/><w:basedOn w:val="Tipodeletrapredefinidodopargrafo"/><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/><w:sz w:val="18"/></w:rPr></w:style>
<w:style w:type="table" w:customStyle="1" w:styleId="Table"><w:name w:val="Table"/><w:basedOn w:val="Tabelanormal"/><w:tblPr><w:tblBorders><w:top w:val="single" w:sz="6" w:space="0" w:color="auto"/><w:bottom w:val="single" w:sz="6" w:space="0" w:color="auto"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="auto"/></w:tblBorders><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>
"""

tmp = DST + '.tmp'
zin = zipfile.ZipFile(DST)
with zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        data = zin.read(item.filename)
        if item.filename == 'word/styles.xml':
            s = data.decode('utf-8')
            defined = set(re.findall(r'w:styleId="([^"]+)"', s))
            add = ''.join(b for b in re.findall(r'<w:style .*?</w:style>',
                                                NEW_STYLES, re.S)
                          if re.search(r'w:styleId="([^"]+)"', b).group(1)
                          not in defined)
            if 'Tabelanormal' not in defined:
                add = add.replace('<w:basedOn w:val="Tabelanormal"/>', '')
            if 'Legenda' not in defined:
                add = add.replace('<w:basedOn w:val="Legenda"/>',
                                  '<w:basedOn w:val="Normal"/>')
            s = s.replace('</w:styles>', add + '</w:styles>')
            data = s.encode('utf-8')
            print(f"[i] {add.count('<w:style ')} estilos acrescentados a styles.xml")
        if item.filename == 'word/settings.xml':
            s = data.decode('utf-8')
            if 'updateFields' not in s:
                s = s.replace('<w:settings', '<w:settings', 1)
                s = re.sub(r'(<w:settings[^>]*>)', r'\1<w:updateFields w:val="true"/>', s, 1)
                data = s.encode('utf-8')
                print("[i] settings.xml: updateFields activado")
        zout.writestr(item, data)
zin.close()
shutil.move(tmp, DST)
print(f"[ok] {DST}")
