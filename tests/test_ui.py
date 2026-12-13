import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import pytest
pytest.importorskip('PySide6')
from PySide6.QtWidgets import QApplication
from wintrace.ui import Window, LABELS


def test_window_and_filter():
    app = QApplication.instance() or QApplication([])
    w = Window()
    w.scan_done({'created_at':'test','sections':{'processes':{'status':'ok','rows':[{'pid':1,'name':'alpha','path':'a'},{'pid':2,'name':'beta','path':'b'}]}}})
    w.nav.setCurrentRow(1)
    assert w.table.rowCount() == 2
    w.search.setText('beta')
    assert w.table.rowCount() == 1
    assert w.table.item(0,1).text() == 'beta'
    w.close()


def test_new_pages():
    app = QApplication.instance() or QApplication([])
    w = Window()
    w.scan_done({'created_at':'test','sections':{'history':{'status':'partial','rows':[{'name':'notepad.exe','path':'C:/notepad.exe','time_utc':'2026-12-13','pid':'12','source':'Security 4688'}], 'sources':{'Security 4688':{'status':'ok','count':1},'Sysmon 1':{'status':'unavailable','error':'missing'}}}}})
    w.nav.setCurrentRow(6)
    assert w.table.rowCount() == 1
    assert w.table.item(0,1).text() == 'notepad.exe'
    w.nav.setCurrentRow(len(LABELS)+1)
    assert w.pages.currentIndex() == 2
    assert not w.vt_btn.isEnabled()
    w.show_file({'sha256':'a'*64})
    w.busy(False)
    assert w.vt_btn.isEnabled()
    w.show_vt({'status':'not_found'})
    assert 'не найден' in w.status.text()
    w.close()


def test_snapshot_and_monitor_pages():
    app = QApplication.instance() or QApplication([])
    w=Window()
    w.nav.setCurrentRow(len(LABELS)+2)
    assert w.pages.currentIndex()==3
    w.nav.setCurrentRow(len(LABELS)+3)
    assert w.pages.currentIndex()==4
    assert not w.monitor.isActive()
    w.baseline={'sections':{'processes':{'status':'ok','rows':[]}}}
    w.report={'sections':{'processes':{'status':'ok','rows':[{'pid':1,'name':'test'}]}}}
    w.compare_snapshot()
    assert 'Изменений: 1' in w.snap_view.toPlainText()
    w.close()


def test_risk_filter_and_full_reason():
    app = QApplication.instance() or QApplication([])
    w=Window()
    reason='Полная причина предупреждения '*20
    rows=[{'name':'a','score':45,'classification':'Потенциальная угроза','reason':reason},{'name':'b','score':0,'classification':'Неизвестно / информация'}]
    w.scan_done({'created_at':'test','sections':{'findings':{'status':'ok','rows':rows}}})
    w.nav.setCurrentRow(list(LABELS).index('findings')+1)
    assert w.table.rowCount()==1
    assert w.table.item(0,5).text()==reason
    w.risk_filter.setCurrentIndex(1)
    assert w.table.rowCount()==2
    w.close()


def test_dashboard_settings_and_language(monkeypatch,tmp_path):
    monkeypatch.setenv('WINTRACE_CONFIG_DIR',str(tmp_path))
    app=QApplication.instance() or QApplication([])
    w=Window(preferences={'language':'ru'},start_updates=False)
    assert w.metrics['risk'][1].text()=='—'
    assert not w.windowIcon().isNull()
    w.nav.setCurrentRow(len(LABELS)+4)
    assert w.pages.currentIndex()==5
    w.lang_choice.setCurrentIndex(1); w.interval.setValue(15); w.save_preferences()
    assert w.nav.item(0).text()=='Overview' and w.heading.text()=='Settings'
    assert w.monitor.interval()==15000
    w.scan_done({'created_at':'demo','sections':{'processes':{'status':'ok','rows':[{'pid':1,'name':'demo'}]}},'risk':{'score':0,'findings':0,'incomplete':['connections'],'note':'demo'}})
    assert w.metrics['processes'][1].text()=='1' and w.metrics['risk'][1].text()=='0/100'
    w.nav.setCurrentRow(1); assert w.table.horizontalHeaderItem(1).text()=='Name'
    w.close()
