import random, math
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
import glob
F=glob.glob('/home/albertojf/.claude/skills/synced/*/canvas-design/canvas-fonts')[0]
pdfmetrics.registerFont(TTFont('Mono',F+'/DMMono-Regular.ttf'))
pdfmetrics.registerFont(TTFont('Jura',F+'/Jura-Light.ttf'))
W,H=1190,1684  # A2-ish ratio in pt
paper=(0.957,0.945,0.918); ink=(0.11,0.11,0.13); red=(0.78,0.22,0.12)
c=canvas.Canvas('lattice_resolve.pdf',pagesize=(W,H),pageCompression=1)
c.setFillColorRGB(*paper); c.rect(0,0,W,H,stroke=0,fill=1)
M=110; cols=23; N=514
gx=(W-2*M)/(cols-1); gy=gx
rows=math.ceil(N/cols)
top=(H+(rows-1)*gx)/2+34
random.seed(514)
bx=M+(W-2*M)*0.58   # boundary x
# vertical extent of grid
y0=top-(rows-1)*gy
pts=[]
for i in range(N):
    r,k=divmod(i,cols)
    x=M+k*gx; y=top-r*gy
    pts.append((x,y))
# ticks along top & left (survey marks)
c.setStrokeColorRGB(*ink); c.setLineWidth(0.4)
for k in range(cols):
    x=M+k*gx; c.line(x,top+34,x,top+34+(8 if k%5==0 else 4))
for r in range(rows):
    y=top-r*gy; c.line(M-34,y,M-34-(8 if r%5==0 else 4),y)
for i,(x,y) in enumerate(pts):
    d=(bx-x)/(bx-M)          # 1 at far left, 0 at boundary
    if d>0:
        s=d**1.6
        dx=random.gauss(0,1)*gx*0.75*s; dy=random.gauss(0,1)*gx*0.75*s
        rad=1.9*(1+random.gauss(0,0.35)*s); rad=max(.7,rad)
        g=0.11+0.55*s*random.random()
        c.setFillColorRGB(*[p+(1-p)*g for p in ink]); px=x+dx; px=(2*(M-18)-px) if px<M-18 else px; c.circle(min(px,bx-4),y+dy,rad,stroke=0,fill=1)
        if s>0.12 and random.random()<0.5:   # ghost of the true address
            c.setStrokeColorRGB(*ink); c.setLineWidth(0.25)
            c.setStrokeAlpha(0.35); c.circle(x,y,1.9,stroke=1,fill=0); c.setStrokeAlpha(1)
    else:
        c.setFillColorRGB(*ink); c.circle(x,y,1.9,stroke=0,fill=1)
# boundary
c.setStrokeColorRGB(*red); c.setLineWidth(0.7)
c.line(bx-0.0,y0-60,bx,top+60)
for j in range(0,int((top+60-(y0-60))//12)+1):
    yy=y0-60+j*12; c.setLineWidth(0.4); c.line(bx-(3 if j%5 else 6),yy,bx+(3 if j%5 else 6),yy)
# captions
c.setFillColorRGB(*ink)
def txt(t,x,y,size=6.5,font='Mono',track=2.2,col=ink,align='l'):
    c.setFont(font,size); c.setFillColorRGB(*col)
    w=sum(pdfmetrics.stringWidth(ch,font,size)+track for ch in t)-track
    x0=x if align=='l' else x-w if align=='r' else x-w/2
    to=c.beginText(x0,y); to.setCharSpace(track); to.setFont(font,size); to.textOut(t); c.drawText(to)
txt('I  —  UNFIXED',M,top+78,col=ink)
txt('II  —  FIXED',W-M,top+78,align='r',col=red)
txt('514',bx,y0-110,size=30,font='Jura',track=1,col=ink,align='c')
txt('SHA-256  83B3EE01F415BE37 · 10B9F05ABCA329CC · 54467D0F7A956B54 · 574E88D266523FD7',M,M-30,size=5.6,col=ink)
txt('PLATE 12',W-M,M-30,size=5.6,align='r',col=ink)
c.showPage(); c.save()
