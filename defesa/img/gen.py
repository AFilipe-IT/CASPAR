import random, math, glob
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
pdfmetrics.registerFont(TTFont('Mono','../fonts/DMMono-Regular.ttf'))
ink=(0.11,0.11,0.13); paper=(0.957,0.945,0.918); red=(0.78,0.22,0.12)

def field(c,x0,y0,w,h,cols,rows,bxf,seed,dotc,rad,alpha=1.0,jit=0.8,lineleft=True):
    random.seed(seed)
    gx=w/(cols-1); gy=h/(rows-1); bx=x0+w*bxf
    for r in range(rows):
        for k in range(cols):
            x=x0+k*gx; y=y0+r*gy
            d=(bx-x)/(bx-x0)
            if d>0:
                s=d**1.5
                px=x+random.gauss(0,1)*gx*jit*s; py=y+random.gauss(0,1)*gx*jit*s
                rr=max(.5,rad*(1+random.gauss(0,.4)*s))
                a=alpha*(1-0.5*s*random.random())
            else:
                px,py,rr,a=x,y,rad,alpha
            px=min(max(px,x0-gx*0.4),x0+w+gx*0.4)
            c.setFillColorRGB(*dotc); c.setFillAlpha(a); c.circle(px,py,rr,stroke=0,fill=1)
    c.setFillAlpha(1)
    return bx

# dark backgrounds, 16:9
def dark(name,seed,bxf,alpha,line):
    W,H=1280,720
    c=canvas.Canvas(name,pagesize=(W,H))
    c.setFillColorRGB(*ink); c.rect(0,0,W,H,stroke=0,fill=1)
    bx=field(c,40,40,W-80,H-80,33,19,bxf,seed,paper,2.1,alpha)
    if line:
        c.setStrokeColorRGB(*red); c.setLineWidth(1.2); c.line(bx,20,bx,H-20)
    c.save()
dark('bg_title.pdf',11,0.70,0.34,True)
dark('bg_dark.pdf',23,0.62,0.20,False)
dark('bg_end.pdf',31,0.66,0.30,True)

# slide-6 diagram, light, ratio 14:5.4
W,H=1400,540
c=canvas.Canvas('boundary.pdf',pagesize=(W,H))
bx=field(c,20,70,W-40,H-130,36,12,0.56,7,ink,3.4,1.0,1.0)
c.setStrokeColorRGB(*red); c.setLineWidth(1.6); c.line(bx,40,bx,H-20)
c.setFont('Mono',11); c.setFillColorRGB(*ink)
def lab(t,x,y,col,al='l'):
    c.setFillColorRGB(*col); to=c.beginText(x,y); to.setFont('Mono',11); to.setCharSpace(3); to.textOut(t)
    wd=sum(pdfmetrics.stringWidth(ch,'Mono',11)+3 for ch in t)
    c.drawText(to)
lab('CONSTRUÇÃO',20,H-12,ink); lab('AVALIAÇÃO',bx+14,H-12,red)
c.save()
