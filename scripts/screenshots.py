"""Capture the actual Qt UI using synthetic data only (no local scan)."""
import os, sys
from pathlib import Path
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from PySide6.QtWidgets import QApplication
from wintrace.ui import Window,STYLE,LABELS

app=QApplication([]); app.setStyle('Fusion'); app.setStyleSheet(STYLE)
w=Window(preferences={'language':'en'},start_updates=False); w.resize(1280,800)
rows={k:[] for k in LABELS}
rows['processes']=[{'pid':i,'name':'DemoApp.exe','path':'C:/Demo/DemoApp.exe','signature':'Valid'} for i in range(112)]
rows['connections']=[{} for _ in range(24)]
rows['findings']=[{'score':45,'classification':'Потенциальная угроза','name':'DemoUnsigned.exe','signature':'NotSigned','reason':'У файла отсутствует цифровая подпись. Одновременно наблюдаются автозапуск и внешнее соединение; требуется ручная проверка.','path':'C:/Demo/DemoUnsigned.exe'}]
report={'created_at':'2026-01-01T12:00:00Z (DEMO)','sections':{k:{'status':'ok','rows':v} for k,v in rows.items()},'risk':{'score':45,'findings':1,'informational':0,'incomplete':[],'signature_coverage':{'checked':95,'total':112,'no_path':0,'unknown':17},'note':'Synthetic example — not a real scan.'}}
w.scan_done(report); w.show(); app.processEvents()
out=Path(__file__).resolve().parents[1]/'docs'/'screenshots'; out.mkdir(exist_ok=True)
for idx,name in [(0,'dashboard'),(list(LABELS).index('findings')+1,'findings'),(len(LABELS)+4,'settings')]:
    w.nav.setCurrentRow(idx); app.processEvents()
    if not w.grab().save(str(out/(name+'.png'))): raise RuntimeError('Screenshot save failed')
w.close()
