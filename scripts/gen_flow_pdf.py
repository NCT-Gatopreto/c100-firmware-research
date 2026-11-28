# -*- coding: utf-8 -*-
"""Gera o PDF do fluxo de firmware da Canon C100 Mark II (achados de RE)."""
import sys, math
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, PageBreak,
                                Table, TableStyle, Flowable)
from reportlab.graphics.shapes import Drawing, Rect, String, Line, Polygon, Group

OUT = sys.argv[1]

# ---------- paleta ----------
C_SENSOR = colors.HexColor("#2563eb")
C_PROC   = colors.HexColor("#0891b2")
C_VIN    = colors.HexColor("#0d9488")
C_ENC    = colors.HexColor("#ea580c")
C_CONT   = colors.HexColor("#d97706")
C_SLOT   = colors.HexColor("#16a34a")
C_HDMI   = colors.HexColor("#7c3aed")
C_RAW    = colors.HexColor("#6b7280")
C_LINE   = colors.HexColor("#334155")
C_BG     = colors.white
INK      = colors.HexColor("#0f172a")

styles = getSampleStyleSheet()
H1 = ParagraphStyle('H1', parent=styles['Heading1'], fontName='Helvetica-Bold',
                    fontSize=15, textColor=INK, spaceBefore=10, spaceAfter=6)
H2 = ParagraphStyle('H2', parent=styles['Heading2'], fontName='Helvetica-Bold',
                    fontSize=11.5, textColor=colors.HexColor("#1e3a8a"), spaceBefore=8, spaceAfter=3)
BODY = ParagraphStyle('BODY', parent=styles['Normal'], fontName='Helvetica',
                      fontSize=9.3, leading=13.5, textColor=INK, spaceAfter=5)
SMALL = ParagraphStyle('SMALL', parent=BODY, fontSize=8, leading=11, textColor=colors.HexColor("#475569"))
CAP = ParagraphStyle('CAP', parent=BODY, fontSize=8, leading=10.5, textColor=colors.HexColor("#475569"),
                     alignment=TA_CENTER, spaceBefore=2, spaceAfter=8)
TITLE = ParagraphStyle('TITLE', parent=styles['Title'], fontName='Helvetica-Bold', fontSize=22,
                       textColor=INK, alignment=TA_CENTER, spaceAfter=4)
SUB = ParagraphStyle('SUB', parent=BODY, fontSize=12, alignment=TA_CENTER,
                     textColor=colors.HexColor("#475569"), spaceAfter=2)
MONO = ParagraphStyle('MONO', parent=BODY, fontName='Courier', fontSize=8.3, leading=11)

def wrap_text(text, maxchars):
    out=[]
    for para in text.split("\n"):
        words=para.split(); cur=""
        for w in words:
            if len(cur)+len(w)+1<=maxchars: cur=(cur+" "+w).strip()
            else:
                if cur: out.append(cur)
                cur=w
        out.append(cur)
    return out

def box(g, x, y, w, h, title, sub=None, fill=C_PROC, tcolor=colors.white,
        fs=8.5, maxc=28, dashed=False):
    r=Rect(x, y, w, h, rx=5, ry=5)
    r.fillColor=fill; r.strokeColor=colors.HexColor("#1e293b"); r.strokeWidth=0.8
    if dashed: r.strokeDashArray=[3,2]; r.fillColor=colors.HexColor("#e5e7eb"); tcolor=INK
    g.add(r)
    lines=wrap_text(title, maxc)
    sublines=wrap_text(sub, maxc+6) if sub else []
    total=len(lines)*(fs+2)+(len(sublines)*(7.2) if sublines else 0)
    cy=y+h/2+total/2-fs
    for ln in lines:
        s=String(x+w/2, cy, ln, textAnchor='middle'); s.fontName='Helvetica-Bold'
        s.fontSize=fs; s.fillColor=tcolor; g.add(s); cy-=(fs+2)
    for ln in sublines:
        s=String(x+w/2, cy, ln, textAnchor='middle'); s.fontName='Helvetica'
        s.fontSize=6.6; s.fillColor=(colors.HexColor("#334155") if dashed else colors.HexColor("#f1f5f9"))
        g.add(s); cy-=7.2

def arrow(g, x1, y1, x2, y2, color=C_LINE, w=1.4, dashed=False, label=None):
    ln=Line(x1,y1,x2,y2); ln.strokeColor=color; ln.strokeWidth=w
    if dashed: ln.strokeDashArray=[4,3]
    g.add(ln)
    ang=math.atan2(y2-y1, x2-x1); al=7; aw=3.4
    p1=(x2, y2)
    p2=(x2-al*math.cos(ang)+aw*math.sin(ang), y2-al*math.sin(ang)-aw*math.cos(ang))
    p3=(x2-al*math.cos(ang)-aw*math.sin(ang), y2-al*math.sin(ang)+aw*math.cos(ang))
    poly=Polygon([p1[0],p1[1],p2[0],p2[1],p3[0],p3[1]]); poly.fillColor=color; poly.strokeColor=color
    g.add(poly)
    if label:
        mx,my=(x1+x2)/2,(y1+y2)/2
        s=String(mx+4, my+2, label); s.fontName='Helvetica'; s.fontSize=6.5; s.fillColor=C_LINE; g.add(s)

# ================= DIAGRAMA 1: fluxo principal =================
def diagram_main():
    W,H=468,486
    d=Drawing(W,H)
    g=Group()
    cx=W/2
    # coluna compartilhada (topo)
    box(g, cx-120, 436, 240, 42, "Sensor Super35 \"HD CMOS PRO\"",
        "~4K fotossitios (3840x2160) - opera como sensor HD", fill=C_SENSOR, maxc=34)
    arrow(g, cx, 436, cx, 414, label="leitura (VD)")
    box(g, cx-120, 372, 240, 40, "Leitura do sensor (Vertical Drive)",
        "Omar_SensorVdProc - timing por modo de scan", fill=C_PROC, maxc=34)
    arrow(g, cx, 372, cx, 350)
    box(g, cx-120, 308, 240, 40, "Processamento HD CMOS PRO",
        "debayer + combina 4->1  =>  1080 (RGB/YCbCr)", fill=C_PROC, maxc=34)
    arrow(g, cx, 308, cx, 286)
    box(g, cx-120, 246, 240, 38, "Pipeline de video (VIN)",
        "Duke / vicp - quadro 1080 continuo", fill=C_VIN, maxc=34)
    # ponto de ramificacao
    bx=cx; by=246
    arrow(g, bx, by, bx, 228)
    # linha horizontal de split
    lnl=Line(120,228,348,228); lnl.strokeColor=C_LINE; lnl.strokeWidth=1.4; g.add(lnl)
    # ramo esquerdo (gravacao)
    lx=120
    arrow(g, lx,228, lx,210)
    box(g, lx-85, 170, 170, 40, "Encoder TRIC_ENC (H.264)",
        "1080 4:2:0 8-bit - CWR_TRIC_ENC_INIT_PARAM_T", fill=C_ENC, maxc=30)
    arrow(g, lx,170, lx,152)
    box(g, lx-85, 114, 170, 38, "Container MP4 / AVCHD",
        "bitrate do modo (max 35 Mbps)", fill=C_CONT, maxc=30)
    arrow(g, lx,114, lx,96)
    box(g, lx-85, 60, 170, 36, "RecorderMovieMedia[MAIN/SUB]",
        "bitrate por slot: +0x10 / +0x24", fill=C_CONT, maxc=30)
    # dois cartoes
    arrow(g, lx-40,60, lx-40,40); arrow(g, lx+40,60, lx+40,40)
    box(g, lx-80, 8, 72, 32, "Cartao SD A", "(MAIN)", fill=C_SLOT, maxc=14)
    box(g, lx+8, 8, 72, 32, "Cartao SD B", "(SUB)", fill=C_SLOT, maxc=14)
    # ramo direito (HDMI)
    rx=348
    arrow(g, rx,228, rx,210)
    box(g, rx-90, 170, 180, 40, "Saida de linha / display",
        "DlphLineSetOutputFormat", fill=C_HDMI, maxc=32)
    arrow(g, rx,170, rx,152)
    box(g, rx-90, 108, 180, 44, "Saida HDMI",
        "1080 4:2:2 8-bit (nao comprimido)", fill=C_HDMI, maxc=32)
    arrow(g, rx,108, rx,86)
    box(g, rx-90, 50, 180, 36, "Gravador externo", "(Atomos / Blackmagic)", fill=C_SLOT, maxc=32)
    d.add(g)
    return d

# ================= DIAGRAMA 2: encoder =================
def diagram_encoder():
    W,H=468,250
    d=Drawing(W,H); g=Group()
    box(g, 10, 190, 150, 44, "Modo de gravacao (usuario)",
        "indice -> FUN_fc16afcc", fill=C_SENSOR, maxc=26)
    arrow(g, 160, 212, 185, 212, label="modo")
    box(g, 185, 190, 150, 44, "Seletor de bitrate",
        "switch(modo) -> constante 0x0400_<kbps>", fill=C_ENC, maxc=28)
    arrow(g, 335, 212, 360, 212)
    box(g, 360, 190, 100, 44, "cfg do codec", "codec_type=2", fill=C_CONT, maxc=18)
    arrow(g, 245, 190, 245, 150)
    box(g, 70, 96, 330, 52, "CWR_TRIC_ENC_INIT_PARAM_T (FUN_fc25d780)",
        "ConBitRate[0x18]  VesAveBitRate[0x1e]  VesMaxBitRate[0x1f]  VesBuffSize[0x3]  VesProfile[0x24]  VesHsize/Vsize[0x1a/0x1b]",
        fill=C_VIN, maxc=40)
    arrow(g, 235, 96, 235, 56)
    box(g, 120, 16, 230, 40, "Engine de HW TRIC_ENC -> H.264 1080 4:2:0",
        "bitrate e parametro (u16 kbps) -> teto estrutural ~65 Mbps", fill=C_ENC, maxc=40)
    d.add(g)
    return d

# ================= DIAGRAMA 3: RAW =================
def diagram_raw():
    W,H=468,150
    d=Drawing(W,H); g=Group()
    box(g, 8, 96, 120, 42, "Sensor (leitura cheia)", "one-shot", fill=C_SENSOR, maxc=22)
    arrow(g, 128, 117, 150, 117)
    box(g, 150, 96, 130, 42, "DoOneshotCaptureRawData",
        "DCCD - Bayer RGGB 14-bit", fill=C_RAW, maxc=24)
    arrow(g, 280, 117, 302, 117)
    box(g, 302, 96, 158, 42, "Buffer raw (RAM)",
        "addr + H + V (GetImgRawDataAdd)", fill=C_RAW, maxc=30)
    arrow(g, 215, 96, 215, 60, color=C_RAW, dashed=True, label="sem writer DNG")
    box(g, 70, 14, 300, 40, "(nao existe) arquivo .dng/.tif no cartao",
        "exigiria encoder DNG custom + trigger de captura", fill=colors.HexColor("#e5e7eb"),
        tcolor=INK, maxc=46, dashed=True)
    d.add(g)
    return d

# ---------- montagem ----------
def build():
    doc=SimpleDocTemplate(OUT, pagesize=A4, leftMargin=18*mm, rightMargin=18*mm,
                          topMargin=16*mm, bottomMargin=14*mm,
                          title="Canon C100 Mark II - Fluxo de Firmware",
                          author="Pesquisa de engenharia reversa")
    S=[]
    S.append(Spacer(1,8))
    S.append(Paragraph("Canon EOS C100 Mark II", TITLE))
    S.append(Paragraph("Fluxo de Firmware: da Captacao a Entrega", SUB))
    S.append(Paragraph("Mapa dos processos descobertos por engenharia reversa - DIGIC DV 4 / DryOS", SMALL_C()))
    S.append(Spacer(1,10))
    S.append(Paragraph("Documento de pesquisa pessoal. Baseado em analise estatica do firmware oficial "
                       "descriptografado (VKI7.FIM), com Ghidra 12.2 e scripts proprios. Enderecos no espaco "
                       "de runtime (base 0xFC000000). Nenhum firmware ou chave e distribuido; nada e gravado "
                       "na camera.", SMALL))
    S.append(Spacer(1,6))

    S.append(Paragraph("1. Visao geral do hardware", H1))
    S.append(Paragraph(
        "A C100 Mark II e uma camera Cinema EOS construida sobre o processador <b>DIGIC DV 4</b> rodando o "
        "sistema operacional de tempo real <b>DryOS</b>, com o sensor Super35 <b>\"HD CMOS PRO\"</b>. Embora o "
        "sensor tenha fotossitios da ordem de 4K (~3840x2160), toda a cadeia de imagem opera como um "
        "<b>pipeline HD (1080)</b>: o sensor e lido por inteiro e o processamento proprietario combina os "
        "fotossitios (4 -> 1) para gerar um quadro 1080 de alta qualidade. Esse e o ponto-chave que define os "
        "limites descritos adiante.", BODY))

    S.append(Paragraph("2. Fluxo principal: captacao -&gt; entrega", H1))
    S.append(Paragraph(
        "O diagrama abaixo mostra o caminho completo. A partir do pipeline de video (quadro 1080 continuo) o "
        "fluxo se divide em dois ramos independentes: <b>gravacao interna</b> (encoder -&gt; container -&gt; "
        "cartoes SD) e <b>saida HDMI</b>. Em paralelo, existe um caminho de <b>RAW de fabrica</b> que nao se "
        "conecta a entrega.", BODY))
    S.append(diagram_main())
    S.append(Paragraph("Figura 1 - Fluxo de dados do sensor ate os cartoes SD e a saida HDMI. "
                       "O bloco tracejado (RAW/DCCD) e uma ferramenta de fabrica, isolada da entrega.", CAP))

    S.append(PageBreak())
    S.append(Paragraph("3. Caminho de gravacao interna (encoder)", H1))
    S.append(Paragraph(
        "O quadro 1080 processado alimenta o <b>encoder de hardware TRIC_ENC</b>, configurado pela struct "
        "<font face='Courier'>CWR_TRIC_ENC_INIT_PARAM_T</font> (montada por <font face='Courier'>FUN_fc25d780</font>). "
        "O bitrate de cada modo e uma constante <font face='Courier'>0x0400_&lt;kbps&gt;</font> escolhida por "
        "<font face='Courier'>FUN_fc16afcc</font>; o valor segue para os campos ConBitRate/VesAveBitRate/VesMaxBitRate "
        "do encoder. O resultado e H.264 <b>1080 4:2:0 8-bit</b> em container MP4/AVCHD, e e gravado por slot "
        "(MAIN/SUB) via a struct <font face='Courier'>RecorderMovieMedia</font>.", BODY))
    S.append(diagram_encoder())
    S.append(Paragraph("Figura 2 - Cadeia de configuracao do encoder e do bitrate.", CAP))

    S.append(Paragraph("3.1 Struct RecorderMovieMedia (bitrate por slot)", H2))
    t1=Table([
        ["Campo","Offset (MAIN)","Offset (SUB)"],
        ["number","+0x00","+0x14"],
        ["type","+0x04","+0x18"],
        ["relay","+0x08","+0x1c"],
        ["rec_switch","+0x0c","+0x20"],
        ["bitrate","+0x10","+0x24"],
    ], colWidths=[150,110,110])
    t1.setStyle(tbl_style())
    S.append(t1)
    S.append(Paragraph("Array de 2 entradas (stride 0x14), base em RAM 0x008f3464. Campos de 4 bytes.", SMALL))
    S.append(Spacer(1,6))

    S.append(Paragraph("3.2 Tabela de bitrate por modo (constantes)", H2))
    t2=Table([
        ["Modo (case)","Constante","kbps","Mbps"],
        ["1","0x040005DC","1500","1.5"],
        ["3","0x04000FA0","4000","4"],
        ["8","0x04004268","17000","17"],
        ["9","0x04005DC0","24000","24"],
        ["0xb","0x040088B8","35000","35 (max)"],
    ], colWidths=[110,120,90,90])
    t2.setStyle(tbl_style())
    S.append(t2)
    S.append(Paragraph("Offsets no arquivo: 0x16b32c..0x16b344. Os 16 bits altos (0x0400) sao iguais em todos os "
                       "modos (mesmo codec/chroma); os 16 bits baixos = bitrate em kbps. Como o campo e u16, o "
                       "teto estrutural e ~65 Mbps.", SMALL))

    S.append(Paragraph("4. Caminho de saida HDMI", H1))
    S.append(Paragraph(
        "Em paralelo a gravacao, o pipeline alimenta a saida de linha (<font face='Courier'>DlphLineSetOutputFormat</font>), "
        "que entrega <b>HDMI 1080 4:2:2 8-bit</b> nao comprimido. As strings de formato de cor (YCbCr422/RGB444/"
        "YCbCr444) pertencem a este caminho de saida/display - nao ao codec interno (que e 4:2:0). "
        "Por isso o 4:2:2 real da C100 II existe pela saida HDMI, para um gravador externo.", BODY))

    S.append(Paragraph("5. Caminho de RAW (uso de fabrica)", H1))
    S.append(Paragraph(
        "Existe um caminho de raw Bayer (RGGB 14-bit) com buffer acessivel (endereco + H + V) e funcoes "
        "<font face='Courier'>DoOneshotCaptureRawData</font> / <font face='Courier'>GetImgRawDataAdd</font>. Porem "
        "e uma ferramenta de <b>fabrica/ajuste</b> (Omar/Marius_FaTestRec, Oneshot WB, DCCD) para calibracao e "
        "mapeamento de pixel defeituoso - captura de <b>quadro unico</b>, sem escritor de DNG/TIFF e sem "
        "exposicao ao usuario.", BODY))
    S.append(diagram_raw())
    S.append(Paragraph("Figura 3 - O caminho de RAW existe, mas e one-shot de fabrica e nao gera arquivo.", CAP))
    S.append(Paragraph(
        "A foto JPG do usuario (<font face='Courier'>FUN_fc0b27ee</font>) NAO usa este caminho: ela passa pelo "
        "mesmo pipeline HD do video (<font face='Courier'>FUN_fc0e8e30 -&gt; FUN_fc0e74f2</font>), por isso e "
        "1080 (quadro processado), e nao a leitura cheia do sensor.", BODY))

    S.append(PageBreak())
    S.append(Paragraph("6. Limites de formato e framerate", H1))
    S.append(Paragraph(
        "Tres enumeracoes independentes confirmam o teto: a tabela de modos de gravacao (M28/M24/M17/M35_1920_1080, "
        "M4_1280_720), os modos de scan (zPScanMode 30F/60F, sem 120F) e a enum FBC_FRAME_RATE (ate 60P). O "
        "engine de frame-time aceita ate 120p (DAT_fc16bdbc=120000), e o sensor tem enum de 120 "
        "(zSensor_FrameRate_120), mas sao maquinaria latente da base compartilhada: nao ha modo de scan que a "
        "concretize neste corpo. A framerate vem de dados de timing por modo de scan (VdProc), nao de um flag.", BODY))

    S.append(Paragraph("7. Enderecos e simbolos principais", H1))
    t3=Table([
        ["Simbolo / item","Endereco (runtime)","Papel"],
        ["Base de carga (flash XIP)","0xFC000000","inicio da imagem"],
        ["FUN_fc16afcc","0xFC16AFCC","seletor de bitrate por modo"],
        ["FUN_fc25d780","0xFC25D780","monta CWR_TRIC_ENC_INIT_PARAM_T"],
        ["RecorderMovieMedia (global)","0x008F3464 (RAM)","struct de slots MAIN/SUB"],
        ["DlphLineSetOutputFormat","~0xFC1E7974","config de saida HDMI/linha"],
        ["FUN_fc0b27ee","0xFC0B27EE","handler de foto JPG do usuario"],
        ["DoOneshotCaptureRawData","(DCCD)","captura raw one-shot (fabrica)"],
        ["DAT_fc16bdbc","=120000","teto de frame-time (120p)"],
    ], colWidths=[180,120,160])
    t3.setStyle(tbl_style())
    S.append(t3)

    S.append(Paragraph("8. Resumo de viabilidade (por firmware)", H1))
    t4=Table([
        ["Objetivo","Viavel?","Observacao"],
        ["Bitrate maior (1080 4:2:0)","Sim","~35 -> ~65 Mbps (teto u16); limitado por HW/cartao"],
        ["Funcoes de software / overlays","Sim","GUI/propriedades do DryOS"],
        ["RAW still -> DNG","Parcial","projeto do zero; entrega foto, nao video"],
        ["4K gravado","Nao","sem fonte VIN 4K; pipeline 1080"],
        ["4:2:2 interno","Nao","so via HDMI externo"],
        ["Framerate > 59.94P / 120p","Nao","sem modo de scan; nao destravavel"],
    ], colWidths=[165,70,225])
    t4.setStyle(tbl_style(wrap=True))
    S.append(t4)
    S.append(Spacer(1,8))
    S.append(Paragraph("Detalhamento completo e reproducibilidade: FINDINGS.md e scripts/ no repositorio do projeto.", SMALL))

    doc.build(S)

def SMALL_C():
    return ParagraphStyle('SMALLC', parent=SMALL, alignment=TA_CENTER)

def tbl_style(wrap=False):
    st=[
        ('BACKGROUND',(0,0),(-1,0),colors.HexColor("#1e3a8a")),
        ('TEXTCOLOR',(0,0),(-1,0),colors.white),
        ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),
        ('FONTSIZE',(0,0),(-1,-1),8.2),
        ('FONTNAME',(0,1),(-1,-1),'Helvetica'),
        ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white, colors.HexColor("#eff6ff")]),
        ('GRID',(0,0),(-1,-1),0.5,colors.HexColor("#cbd5e1")),
        ('VALIGN',(0,0),(-1,-1),'MIDDLE'),
        ('TOPPADDING',(0,0),(-1,-1),4),('BOTTOMPADDING',(0,0),(-1,-1),4),
        ('LEFTPADDING',(0,0),(-1,-1),6),
    ]
    return TableStyle(st)

if __name__=="__main__":
    build()
    print("PDF gerado:", OUT)

