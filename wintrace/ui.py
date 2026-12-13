from __future__ import annotations
import sys
import json
import html
from pathlib import Path
from . import settings, updates
from .i18n import translate, data_text
from .dashboard import summarize
from PySide6.QtCore import Qt, QThread, Signal, QTimer, Slot
from PySide6.QtGui import QColor, QIcon, QPixmap
from PySide6.QtWidgets import QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QListWidget, QTableWidget, QTableWidgetItem, QHeaderView, QFileDialog, QMessageBox, QLineEdit, QPlainTextEdit, QStackedWidget, QComboBox, QDialog, QDialogButtonBox, QGridLayout, QFrame, QSpinBox, QCheckBox, QFormLayout, QProgressBar
from . import __version__
from .core import scan, inspect_file, export_report, live_sample
from .analysis import compare, load_snapshot, export_html, finding_details
from .virustotal import lookup_hash
LABELS = {'processes': 'Процессы', 'connections': 'Сеть', 'services': 'Службы', 'drivers': 'Драйверы', 'startup': 'Автозагрузка', 'history': 'История запусков', 'tasks': 'Планировщик', 'findings': 'Риски / RAT', 'timeline': 'Хронология'}
COLUMNS = {'processes': [('pid', 'PID'), ('name', 'Имя'), ('path', 'Путь'), ('signature', 'Подпись'), ('signer', 'Издатель'), ('started_at', 'Старт UTC')], 'connections': [('pid', 'PID'), ('name', 'Программа'), ('path', 'Путь'), ('local', 'Локальный адрес'), ('remote', 'Удалённый адрес'), ('status', 'Состояние')], 'services': [('Name', 'Имя'), ('DisplayName', 'Название'), ('State', 'Состояние'), ('StartMode', 'Запуск'), ('PathName', 'Путь'), ('signature', 'Подпись'), ('signer', 'Издатель')], 'drivers': [('Name', 'Имя'), ('DisplayName', 'Название'), ('State', 'Состояние'), ('StartMode', 'Запуск'), ('PathName', 'Путь')], 'startup': [('Name', 'Имя'), ('Command', 'Команда'), ('Location', 'Расположение'), ('User', 'Пользователь'), ('signature', 'Подпись'), ('signer', 'Издатель')], 'history': [('time_utc', 'Время UTC'), ('name', 'Имя'), ('path', 'Путь'), ('pid', 'PID'), ('source', 'Источник')], 'tasks': [('TaskName', 'Имя'), ('TaskPath', 'Папка'), ('State', 'Статус'), ('Actions', 'Действия'), ('signature', 'Подпись'), ('signer', 'Издатель')], 'findings': [('score', 'Баллы'), ('classification', 'Класс'), ('name', 'Имя'), ('signature', 'Подпись'), ('signer', 'Издатель'), ('reason', 'Причина'), ('path', 'Путь')], 'timeline': [('time_utc', 'Время UTC'), ('event', 'Событие'), ('name', 'Имя'), ('pid', 'PID'), ('source', 'Источник'), ('path', 'Путь')]}
STYLE = 'QWidget { background: #10151e; color: #e3eaf5; font-family: Segoe UI; font-size: 13px; }\nQLabel#brand {font-size: 26px; font-weight: 700; color: #ff5964;}\nQLabel#heading {font-size: 23px; font-weight: 700;}\nQLabel#muted {color:#a0aec0;}\nQPushButton {background:#263347; border:1px solid #38485f; border-radius:8px; padding:10px 15px;}\nQPushButton:hover {background:#34465f;} QPushButton:disabled {color:#65758c; background:#1a2330;}\nQPushButton#primary {background:#ff5964;color:#1d1014;font-weight:700;border:0;}\nQPushButton#primary:disabled {background:#334d48;color:#9fb8b3;}\nQListWidget, QTableWidget, QPlainTextEdit, QLineEdit {background:#161e2b;border:1px solid #283549;border-radius:8px;padding:6px;}\nQListWidget::item {padding:13px 8px;} QListWidget::item:selected {background:#29435a;color:#ffb1b6;}\nQHeaderView::section {background:#202c3d;color:#b9c9dd;border:0;padding:9px;}\nQTableWidget {gridline-color:#263447;alternate-background-color:#1a2330;}\nQTableWidget::item:selected {background:#335168;}\nQLineEdit {padding:10px;}'

STYLE += """
QFrame#metric {background:#161e2b;border:1px solid #344155;border-radius:12px;}
QFrame#metric QLabel {background:transparent;}
QLabel#metricValue {font-size:29px;font-weight:700;color:#f2f6fc;}
QLabel#metricCaption {color:#a0aec0;font-size:12px;}
QProgressBar {background:#263347;border:0;border-radius:4px;min-height:8px;max-height:8px;}
QProgressBar::chunk {background:#ff5964;border-radius:4px;}
QComboBox,QSpinBox {background:#161e2b;border:1px solid #38485f;padding:8px;border-radius:6px;}
"""

class Worker(QThread):
    progress = Signal(str)
    result = Signal(object)
    failed = Signal(str)

    def __init__(self, task, parent=None):
        super().__init__(parent)
        self.task = task

    def run(self):
        try:
            self.result.emit(self.task(self.progress.emit))
        except Exception as e:
            self.failed.emit(str(e))

class Window(QMainWindow):

    def __init__(self, preferences=None, start_updates=True):
        super().__init__()
        self.preferences = settings.normalize(preferences) if preferences is not None else settings.load()
        self.language = self.preferences['language']
        self.update_worker = None
        self.update_timer = QTimer(self)
        self.update_timer.setInterval(24 * 60 * 60 * 1000)
        self.update_timer.timeout.connect(self.auto_check)
        self.setWindowIcon(QIcon(str(Path(__file__).parent / 'assets' / 'wintrace.ico')))
        self.setWindowTitle(f'WinTrace {__version__}')
        self.resize(1120, 700)
        self.setMinimumSize(760, 480)
        self.report = None
        self.worker = None
        self.file_result = None
        self.baseline = None
        self.live_previous = None
        self.live_lines = []
        self.monitor = QTimer(self)
        self.monitor.setInterval(self.preferences['monitor_seconds'] * 1000)
        self.monitor.timeout.connect(self.monitor_tick)
        outer = QWidget()
        self.setCentralWidget(outer)
        layout = QHBoxLayout(outer)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(20)
        side = QVBoxLayout()
        layout.addLayout(side)
        brand_row = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(QPixmap(str(Path(__file__).parent / 'assets' / 'logo.png')).scaled(48, 48, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation))
        brand_row.addWidget(logo)
        brand = QLabel('WinTrace')
        brand.setObjectName('brand')
        brand_row.addWidget(brand, 1)
        side.addLayout(brand_row)
        sub = QLabel('ENDPOINT INVENTORY')
        sub.setObjectName('muted')
        side.addWidget(sub)
        self.nav = QListWidget()
        self.nav.setFixedWidth(205)
        self.nav.addItems(self.nav_labels())
        side.addWidget(self.nav, 1)
        note = QLabel('READ-ONLY  /  v' + __version__)
        note.setObjectName('muted')
        side.addWidget(note)
        content = QVBoxLayout()
        layout.addLayout(content, 1)
        top = QHBoxLayout()
        content.addLayout(top)
        self.heading = QLabel(self.t('Обзор'))
        self.heading.setObjectName('heading')
        top.addWidget(self.heading, 1)
        self.export_btn = QPushButton(self.t('Экспорт JSON / HTML'))
        self.export_btn.setEnabled(False)
        top.addWidget(self.export_btn)
        self.scan_btn = QPushButton(self.t('Начать проверку'))
        self.scan_btn.setObjectName('primary')
        top.addWidget(self.scan_btn)
        self.status = QLabel(self.t('Готово к проверке.'))
        self.status.setWordWrap(True)
        self.status.setObjectName('muted')
        content.addWidget(self.status)
        self.pages = QStackedWidget()
        content.addWidget(self.pages, 1)
        self.overview = QPlainTextEdit()
        self.overview.setReadOnly(True)
        self.overview.setPlainText(self.t('Это инвентаризация, а не заключение об отсутствии вирусов.'))
        self.pages.addWidget(self.create_dashboard())
        table_page = QWidget()
        tl = QVBoxLayout(table_page)
        tl.setContentsMargins(0, 0, 0, 0)
        self.search = QLineEdit()
        self.search.setPlaceholderText(self.t('Поиск по всем столбцам…'))
        tl.addWidget(self.search)
        self.table = QTableWidget()
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.verticalHeader().hide()
        tl.addWidget(self.table, 1)
        self.risk_controls = QWidget()
        rc = QHBoxLayout(self.risk_controls)
        rc.setContentsMargins(0, 0, 0, 0)
        self.risk_filter = QComboBox()
        self.risk_filter.addItems([self.t('Предупреждения'), self.t('Все результаты'), self.t('Потенциальные угрозы'), self.t('Требуют внимания'), self.t('Неизвестно / информация')])
        rc.addWidget(self.risk_filter, 1)
        self.detail_btn = QPushButton(self.t('Подробности выбранной записи'))
        rc.addWidget(self.detail_btn)
        tl.insertWidget(1, self.risk_controls)
        self.risk_controls.hide()
        self.detail_btn.clicked.connect(self.open_finding)
        self.table.cellDoubleClicked.connect(lambda *_: self.open_finding())
        self.risk_filter.currentIndexChanged.connect(self.render_table)
        self.pages.addWidget(table_page)
        file_page = QWidget()
        fl = QVBoxLayout(file_page)
        fl.setContentsMargins(0, 0, 0, 0)
        self.file_btn = QPushButton(self.t('Выбрать файл для анализа'))
        fl.addWidget(self.file_btn)
        self.file_view = QPlainTextEdit()
        self.file_view.setReadOnly(True)
        self.file_view.setPlainText(self.t('SHA-256 и цифровая подпись выбранного файла. Файл не запускается.'))
        fl.addWidget(self.file_view, 1)
        self.vt_key = QLineEdit()
        self.vt_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.vt_key.setPlaceholderText(self.t('VirusTotal API-ключ (только в памяти)'))
        fl.addWidget(self.vt_key)
        self.vt_btn = QPushButton(self.t('Проверить SHA-256 в VirusTotal'))
        self.vt_btn.setEnabled(False)
        fl.addWidget(self.vt_btn)
        self.vt_note = QLabel(self.t('Только хеш отправляется в VirusTotal. Файл и локальный путь не передаются.'))
        self.vt_note.setWordWrap(True)
        fl.addWidget(self.vt_note)
        self.pages.addWidget(file_page)
        snap_page = QWidget()
        sl = QVBoxLayout(snap_page)
        self.snap_save = QPushButton(self.t('Сохранить текущий снимок JSON'))
        sl.addWidget(self.snap_save)
        self.snap_load = QPushButton(self.t('Загрузить исходный снимок JSON'))
        sl.addWidget(self.snap_load)
        self.snap_compare = QPushButton(self.t('Сравнить с последней проверкой'))
        sl.addWidget(self.snap_compare)
        self.snap_view = QPlainTextEdit()
        self.snap_view.setReadOnly(True)
        self.snap_view.setPlainText(self.t('Сделайте проверку и сохраните снимок. Позже загрузите его, выполните новую проверку и сравните.'))
        sl.addWidget(self.snap_view, 1)
        self.pages.addWidget(snap_page)
        live_page = QWidget()
        ll = QVBoxLayout(live_page)
        self.live_toggle = QPushButton(self.t('Начать мониторинг'))
        ll.addWidget(self.live_toggle)
        self.live_view = QPlainTextEdit()
        self.live_view.setReadOnly(True)
        self.live_view.setMaximumBlockCount(2000)
        self.live_view.setPlainText(self.t('Опрос процессов и сети. Короткие события между опросами могут быть пропущены.'))
        ll.addWidget(self.live_view, 1)
        self.pages.addWidget(live_page)
        self.pages.addWidget(self.create_settings())
        self.snap_save.clicked.connect(self.save_snapshot)
        self.snap_load.clicked.connect(self.open_snapshot)
        self.snap_compare.clicked.connect(self.compare_snapshot)
        self.live_toggle.clicked.connect(self.toggle_monitor)
        self.nav.currentRowChanged.connect(self.render)
        self.search.textChanged.connect(self.render_table)
        self.scan_btn.clicked.connect(self.start_scan)
        self.export_btn.clicked.connect(self.save)
        self.file_btn.clicked.connect(self.choose_file)
        self.vt_btn.clicked.connect(self.check_vt)
        self.nav.setCurrentRow(0)
        self.busy(False)
        self.apply_language()
        if start_updates and self.preferences['auto_updates']:
            self.update_timer.start()
            QTimer.singleShot(1500, self.auto_check)

    def t(self, value):
        return translate(value, self.language)

    def nav_labels(self):
        return [self.t(x) for x in ['Обзор', *LABELS.values(), 'Анализ файла', 'Снимки системы', 'Мониторинг', 'Настройки']]

    def create_dashboard(self):
        page=QWidget(); layout=QVBoxLayout(page); layout.setContentsMargins(0,0,0,0); layout.setSpacing(14)
        self.dash_title=QLabel(); self.dash_title.setObjectName('heading'); layout.addWidget(self.dash_title)
        self.dash_desc=QLabel(); self.dash_desc.setWordWrap(True); self.dash_desc.setObjectName('muted'); layout.addWidget(self.dash_desc)
        grid=QGridLayout(); grid.setSpacing(12); layout.addLayout(grid)
        self.metrics={}
        for i,key in enumerate(('risk','warnings','processes','connections','signatures','coverage')):
            frame=QFrame(); frame.setObjectName('metric'); fl=QVBoxLayout(frame); fl.setContentsMargins(16,12,16,12)
            title=QLabel(); title.setObjectName('metricCaption'); title.setWordWrap(True); value=QLabel('—'); value.setObjectName('metricValue'); fl.addWidget(title); fl.addWidget(value)
            grid.addWidget(frame,i//3,i%3); self.metrics[key]=(title,value)
        self.risk_bar=QProgressBar(); self.risk_bar.setRange(0,100); self.risk_bar.setTextVisible(False); layout.addWidget(self.risk_bar)
        self.dash_state=QLabel(); self.dash_state.setWordWrap(True); self.dash_state.setObjectName('muted'); layout.addWidget(self.dash_state)
        self.dash_open=QPushButton(); self.dash_open.clicked.connect(lambda:self.nav.setCurrentRow(list(LABELS).index('findings')+1)); layout.addWidget(self.dash_open)
        layout.addWidget(self.overview,1)
        return page

    def refresh_dashboard(self):
        labels={'risk':'Индекс риска','warnings':'Предупреждения','processes':'Процессы','connections':'Сетевые подключения','signatures':'Подписи проверены','coverage':'Разделы доступны'}
        values=summarize(self.report)
        for key,(title,value) in self.metrics.items():
            title.setText(self.t(labels[key])); value.setText(values[key])
        self.risk_bar.setValue(values['risk_value'] or 0); self.risk_bar.setVisible(values['risk_value'] is not None)
        self.dash_open.setEnabled(self.report is not None)
        self.dash_state.setText(self.t('Проверка ещё не выполнена') if self.report is None else self.t('Покрытие неполное — проверьте детали.') if values['incomplete'] else self.t('Проверка завершена. Это не гарантия безопасности.'))

    def create_settings(self):
        page=QWidget(); layout=QVBoxLayout(page); form=QFormLayout(); layout.addLayout(form)
        self.lang_choice=QComboBox(); self.lang_choice.addItem('Русский','ru'); self.lang_choice.addItem('English','en'); self.lang_choice.setCurrentIndex(0 if self.language=='ru' else 1)
        self.lang_label=QLabel(); form.addRow(self.lang_label,self.lang_choice)
        self.interval=QSpinBox(); self.interval.setRange(5,60); self.interval.setValue(self.preferences['monitor_seconds']); self.interval_label=QLabel(); form.addRow(self.interval_label,self.interval)
        self.repo_input=QLineEdit(self.preferences['repository']); self.repo_input.setPlaceholderText('owner/WinTrace'); self.repo_label=QLabel(); form.addRow(self.repo_label,self.repo_input)
        self.auto_updates=QCheckBox(); self.auto_updates.setChecked(self.preferences['auto_updates']); form.addRow(self.auto_updates)
        self.settings_note=QLabel(); self.settings_note.setWordWrap(True); layout.addWidget(self.settings_note)
        self.settings_save=QPushButton(); self.settings_save.clicked.connect(self.save_preferences); layout.addWidget(self.settings_save)
        self.update_btn=QPushButton(); self.update_btn.clicked.connect(lambda:self.check_updates(True)); layout.addWidget(self.update_btn)
        self.update_status=QLabel(); self.update_status.setWordWrap(True); self.update_status.setTextFormat(Qt.TextFormat.PlainText); layout.addWidget(self.update_status)
        layout.addStretch(1)
        return page

    def apply_language(self):
        for i,label in enumerate(self.nav_labels()): self.nav.item(i).setText(label)
        for attr,label in {'export_btn':'Экспорт JSON / HTML','scan_btn':'Начать проверку','detail_btn':'Подробности выбранной записи','file_btn':'Выбрать файл для анализа','vt_btn':'Проверить SHA-256 в VirusTotal','vt_note':'Только хеш отправляется в VirusTotal. Файл и локальный путь не передаются.','snap_save':'Сохранить текущий снимок JSON','snap_load':'Загрузить исходный снимок JSON','snap_compare':'Сравнить с последней проверкой','lang_label':'Язык интерфейса','interval_label':'Интервал мониторинга, сек','repo_label':'Репозиторий GitHub','auto_updates':'Проверять обновления при запуске и раз в сутки','settings_save':'Сохранить настройки','update_btn':'Проверить обновления','settings_note':'Для проверки обновлений укажите публичный репозиторий owner/name. Передаётся только запрос к GitHub; файлы не скачиваются и не запускаются.','dash_title':'Состояние системы','dash_desc':'Локальная диагностика Windows • только чтение','dash_open':'Открыть результаты проверки'}.items(): getattr(self,attr).setText(self.t(label))
        self.live_toggle.setText(self.t('Остановить мониторинг' if self.monitor.isActive() else 'Начать мониторинг'))
        if self.snap_view.toPlainText() in (translate('Сделайте проверку и сохраните снимок. Позже загрузите его, выполните новую проверку и сравните.','ru'),translate('Сделайте проверку и сохраните снимок. Позже загрузите его, выполните новую проверку и сравните.','en')):
            self.snap_view.setPlainText(self.t('Сделайте проверку и сохраните снимок. Позже загрузите его, выполните новую проверку и сравните.'))
        if self.live_view.toPlainText() in (translate('Опрос процессов и сети. Короткие события между опросами могут быть пропущены.','ru'),translate('Опрос процессов и сети. Короткие события между опросами могут быть пропущены.','en')): self.live_view.setPlainText(self.t('Опрос процессов и сети. Короткие события между опросами могут быть пропущены.'))
        self.search.setPlaceholderText(self.t('Поиск по всем столбцам…')); self.vt_key.setPlaceholderText(self.t('VirusTotal API-ключ (только в памяти)'))
        for i,label in enumerate(['Предупреждения','Все результаты','Потенциальные угрозы','Требуют внимания','Неизвестно / информация']): self.risk_filter.setItemText(i,self.t(label))
        if self.file_result: self.file_view.setPlainText(self.format_file(self.file_result))
        else: self.file_view.setPlainText(self.t('SHA-256 и цифровая подпись выбранного файла. Файл не запускается.'))
        if self.report: self.scan_done(self.report)
        else:
            self.overview.setPlainText(self.t('Это инвентаризация, а не заключение об отсутствии вирусов.')); self.status.setText(self.t('Готово к проверке.')); self.refresh_dashboard()
        self.render(self.nav.currentRow())

    def save_preferences(self):
        repo=self.repo_input.text().strip()
        if (repo and not settings.valid_repository(repo)) or (self.auto_updates.isChecked() and not repo):
            self.update_status.setText(self.t('Укажите корректный owner/name.')); return
        data={'language':self.lang_choice.currentData(),'monitor_seconds':self.interval.value(),'repository':repo,'auto_updates':self.auto_updates.isChecked()}
        try: settings.save(data)
        except OSError as e: self.update_status.setText(str(e)); return
        self.preferences=settings.normalize(data); self.language=self.preferences['language']; self.monitor.setInterval(self.preferences['monitor_seconds']*1000)
        if self.preferences['auto_updates']: self.update_timer.start()
        else: self.update_timer.stop()
        self.apply_language(); self.update_status.setText(self.t('Настройки сохранены.'))
        if self.preferences['auto_updates']: self.auto_check()

    def auto_check(self):
        if self.preferences['auto_updates']: self.check_updates(False)

    def check_updates(self, manual):
        if self.update_worker is not None and self.update_worker.isRunning(): return
        repo=self.repo_input.text().strip() if manual else self.preferences['repository']
        if not settings.valid_repository(repo): self.update_status.setText(self.t('Укажите корректный owner/name.')); return
        self.update_btn.setEnabled(False); self.update_status.setText(self.t('Проверяем релизы GitHub…'))
        self.update_worker=Worker(lambda _:updates.check(repo),self)
        self.update_manual=manual
        self.update_worker.result.connect(self.update_received)
        self.update_worker.failed.connect(self.update_failed)
        self.update_worker.finished.connect(self.update_finished); self.update_worker.start()

    @Slot(object)
    def update_received(self,result): self.update_done(result,self.update_manual)

    @Slot(str)
    def update_failed(self,error): self.update_status.setText(self.t('Не удалось проверить обновления: ')+error)

    @Slot()
    def update_finished(self):
        self.update_btn.setEnabled(True)
        if self.update_worker is not None:
            self.update_worker.deleteLater(); self.update_worker=None

    def update_done(self,result,manual):
        status=result['status']
        if status=='available':
            text=self.t('Доступна новая версия: ')+result['latest']+'\n'+result['url']; self.update_status.setText(text)
            if not manual: self.status.setText(self.t('Доступна новая версия: ')+result['latest'])
        elif status=='not_found': self.update_status.setText(self.t('Публичный релиз не найден.'))
        else: self.update_status.setText(self.t('Установлена актуальная версия.'))

    def busy(self, active):
        self.scan_btn.setEnabled(not active)
        self.file_btn.setEnabled(not active)
        self.export_btn.setEnabled(not active and self.report is not None)
        self.vt_btn.setEnabled(not active and self.file_result is not None)
        self.vt_key.setEnabled(not active)
        self.snap_save.setEnabled(not active and self.report is not None)
        self.snap_compare.setEnabled(not active and self.report is not None and (self.baseline is not None))

    def launch(self, task, on_result):
        if self.worker is not None and self.worker.isRunning():
            return
        self.busy(True)
        self.worker = Worker(task, self)
        self.worker.progress.connect(lambda name: self.status.setText(self.t('Проверка: ') + self.t(LABELS.get(name, name))))
        self.worker.result.connect(on_result)
        self.worker.failed.connect(self.fail)
        self.worker.finished.connect(lambda: self.busy(False))
        self.worker.start()

    def fail(self, message):
        self.status.setText(self.t('Проверка не завершена.'))
        QMessageBox.warning(self, self.t('Ошибка'), message)

    def start_scan(self):
        self.status.setText(self.t('Сбор данных…'))
        self.launch(scan, self.scan_done)

    def scan_done(self, report):
        self.report = report
        self.refresh_dashboard()
        lines = [self.t('Результаты инвентаризации'), '', 'UTC: ' + report['created_at'], '']
        for k, v in report['sections'].items():
            lines.append(''.join([f'{self.t(LABELS.get(k, k))}', ': ', f"{len(v['rows'])}", self.t(' записей')]) if v['status'] == 'ok' else ''.join([f'{self.t(LABELS.get(k, k))}', ': ', f"{len(v['rows'])}", self.t(' записей; данные неполные — '), f"{v.get('error', '')}"]))
        risk = report.get('risk', {})
        if risk:
            lines[1:1] = [''.join([self.t('Индекс риска: '), f"{risk['score']}", self.t(' / 100; предупреждений: '), f"{risk['findings']}", self.t('; информационных записей: '), f"{risk.get('informational', 0)}"]), self.t('Неполное покрытие: ') + (', '.join((self.t(x) for x in risk['incomplete'])) or self.t('нет отмеченных пропусков')), data_text(risk['note'], self.language)]
            cov = risk.get('signature_coverage', {})
            if cov:
                lines.extend(['', ''.join([self.t('Подписи: проверено '), f"{cov['checked']}", self.t(' из '), f"{cov['total']}", self.t('; без доступного пути: '), f"{cov['no_path']}", self.t('; не проверено / неизвестно: '), f"{cov['unknown']}"]), *cov.get('errors', [])])
        lines += ['', self.t('Это инвентаризация, а не заключение об отсутствии вирусов.')]
        self.overview.setPlainText('\n'.join(lines))
        self.status.setText(self.t('Проверка завершена.'))
        self.render(self.nav.currentRow())

    def render(self, index):
        if index < 0:
            return
        self.heading.setText(self.nav.item(index).text())
        self.pages.setCurrentIndex(0 if index == 0 else 1 if index <= len(LABELS) else index - len(LABELS) + 1)
        if 1 <= index <= len(LABELS):
            self.render_table()

    def render_table(self, *_):
        index = self.nav.currentRow()
        if not 1 <= index <= len(LABELS):
            return
        self.status.setToolTip('')
        k = list(LABELS)[index - 1]
        columns = COLUMNS[k]
        section = (self.report or {}).get('sections', {}).get(k, {})
        rows = section.get('rows', [])
        q = self.search.text().casefold()
        self.risk_controls.setVisible(k == 'findings')
        if k == 'findings':
            choice = self.risk_filter.currentIndex()
            if choice != 1:
                rows = [r for r in rows if (r['score'] >= 20 if choice == 0 else r['score'] >= 40 if choice == 2 else 20 <= r['score'] < 40 if choice == 3 else r['score'] < 20)]
        rows = [r for r in rows if not q or q in ' '.join((str(r.get(key, ''))+' '+str(data_text(r.get(key,''),self.language)) if key in ('classification','reason','event') else str(r.get(key,'')) for key,_ in columns)).casefold()]
        self.table.setSortingEnabled(False)
        self.table.clearContents()
        self.table.setColumnCount(len(columns))
        self.table.setHorizontalHeaderLabels([self.t(title) for _, title in columns])
        self.table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            for j, (key, _) in enumerate(columns):
                val = r.get(key)
                val = data_text(val, self.language) if key in ('classification', 'reason', 'event') else val
                item = QTableWidgetItem('' if val is None else str(val))
                item.setToolTip('<qt>' + html.escape(item.text()) + '</qt>')
                if k == 'findings':
                    item.setData(Qt.ItemDataRole.UserRole, r)
                    if key == 'score':
                        item.setData(Qt.ItemDataRole.DisplayRole, int(val or 0))
                        item.setForeground(QColor('#ff747a' if val >= 40 else '#f0c674' if val >= 20 else '#a0aec0'))
                self.table.setItem(i, j, item)
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents if k == 'findings' else QHeaderView.ResizeMode.Fixed)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        if k == 'findings' and section:
            self.table.setWordWrap(True)
            header = self.table.horizontalHeader()
            for j, width in enumerate([65, 180, 145, 115, 180, 340, 300]):
                self.table.setColumnWidth(j, width)
            self.table.resizeRowsToContents()
            cov = (self.report or {}).get('risk', {}).get('signature_coverage', {})
            suffix = ''.join([self.t(' | Подписи: '), f"{cov['checked']}", '/', f"{cov['total']}", self.t(' проверено; '), f"{cov['no_path']}", self.t(' без пути; '), f"{cov['unknown']}", self.t(' неизвестно')]) if cov else ''
            self.status.setText(''.join([self.t('Показано '), f'{len(rows)}', self.t(' из '), f"{len(section.get('rows', []))}", self.t(' записей')]) + suffix)
            self.status.setToolTip('<qt>' + html.escape('\n'.join(cov.get('errors', [])) or section.get('error', '')) + '</qt>')
        elif k == 'history' and section:
            details = []
            for name, info in section.get('sources', {}).items():
                details.append(f"{name}: {info['count']}" + (self.t(' (лимит)') if info.get('limit_reached') else '') if info['status'] == 'ok' else ''.join([f'{name}', self.t(': недоступно')]))
            self.status.setText(''.join([self.t('До 7 дней; показано '), f'{len(rows)}', self.t(' из '), f"{len(section.get('rows', []))}", '. ']) + '; '.join(details))
            self.status.setToolTip(section.get('error', ''))
        elif section.get('status') in ('unavailable', 'partial'):
            self.status.setText(self.t('Недоступно: ') + section.get('error', ''))
        elif section.get('status') == 'ok':
            self.status.setText(''.join([self.t('Показано '), f'{len(rows)}', self.t(' из '), f"{len(section['rows'])}", self.t(' записей')]))

    def open_finding(self):
        index = self.nav.currentRow()
        if not 1 <= index <= len(LABELS) or list(LABELS)[index - 1] != 'findings':
            return
        item = self.table.item(self.table.currentRow(), 0)
        if item is None:
            return
        row = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(row, dict):
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(self.t('Подробности обнаружения'))
        dialog.resize(760, 560)
        layout = QVBoxLayout(dialog)
        title = QLabel(data_text(row.get('classification', self.t('Подробности')), self.language)); title.setTextFormat(Qt.TextFormat.PlainText)
        title.setObjectName('heading')
        layout.addWidget(title)
        details = QPlainTextEdit()
        details.setReadOnly(True)
        details.setPlainText(finding_details(row, self.language))
        layout.addWidget(details, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def choose_file(self):
        path, _ = QFileDialog.getOpenFileName(self, self.t('Выберите файл'))
        if path:
            self.file_result = None
            self.file_view.clear()
            self.status.setText(self.t('Анализ файла…'))
            self.launch(lambda _: inspect_file(path), self.show_file)

    def show_file(self, result):
        self.file_result = result
        self.file_view.setPlainText(self.format_file(result))
        self.status.setText(self.t('Анализ файла завершён. Подпись не гарантирует безопасность.'))

    def check_vt(self):
        if not self.file_result:
            return
        key = self.vt_key.text().strip()
        if not key:
            QMessageBox.information(self, 'VirusTotal', self.t('Введите API-ключ из профиля VirusTotal.'))
            return
        if QMessageBox.question(self, 'VirusTotal', self.t('Отправить SHA-256 выбранного файла в VirusTotal? Сам файл не отправляется.')) != QMessageBox.StandardButton.Yes:
            return
        sha256 = self.file_result['sha256']
        self.status.setText(self.t('Запрос VirusTotal…'))
        self.launch(lambda _: lookup_hash(sha256, key), self.show_vt)

    def show_vt(self, result):
        self.file_result['virustotal'] = result
        self.file_view.setPlainText(self.format_file(self.file_result))
        if result['status'] == 'not_found':
            self.status.setText(self.t('VirusTotal: хеш не найден. Безопасность неизвестна.'))
        else:
            self.status.setText(''.join([self.t('VirusTotal: вредоносных '), f"{result['malicious']}", self.t(', подозрительных '), f"{result['suspicious']}", self.t('. Не является гарантией безопасности.')]))

    def format_file(self, result):
        labels = {'name': self.t('Имя'), 'path': self.t('Путь'), 'size': self.t('Размер, байт'), 'sha256': 'SHA-256', 'signature': self.t('Подпись'), 'signer': self.t('Издатель'), 'signature_error': self.t('Ошибка подписи'), 'issuer': self.t('Центр сертификации'), 'thumbprint': self.t('Отпечаток сертификата'), 'signature_message': self.t('Сообщение Windows')}
        lines = [f'{label}: {result[key]}' for key, label in labels.items() if key in result]
        for key, title in [('pe', self.t('Структура PE / импорты')), ('virustotal', self.t('VirusTotal (необязательно)'))]:
            if key in result:
                lines.extend(['', title, json.dumps(result[key], ensure_ascii=False, indent=2)])
        return '\n'.join(lines)

    def save_snapshot(self):
        if not self.report:
            return
        path, _ = QFileDialog.getSaveFileName(self, self.t('Локальный снимок'), 'wintrace-snapshot.json', 'JSON (*.json)')
        if path:
            try:
                export_report(self.report, path)
                self.snap_view.setPlainText(self.t('Снимок сохранён локально. Не публикуйте его без проверки личных данных.'))
            except OSError as e:
                self.fail(str(e))

    def open_snapshot(self):
        path, _ = QFileDialog.getOpenFileName(self, self.t('Исходный снимок'), '', 'JSON (*.json)')
        if path:
            try:
                self.baseline = load_snapshot(path)
                self.snap_view.setPlainText(self.t('Исходный снимок: ') + str(self.baseline.get('created_at', '?')))
                self.busy(self.worker is not None and self.worker.isRunning())
            except (OSError, ValueError) as e:
                self.fail(str(e))

    def compare_snapshot(self):
        if self.baseline is None or self.report is None:
            return
        try:
            delta = compare(self.baseline, self.report)
            lines = [''.join([self.t('Изменений: '), f"{len(delta['rows'])}"]), self.t('Пропущены недоступные разделы: ') + ', '.join(delta['skipped']), '']
            lines.extend((f"{r['category']} | {self.t(r['change'])} | {r['detail']}" for r in delta['rows']))
            self.snap_view.setPlainText('\n'.join(lines))
        except (ValueError, TypeError, KeyError) as e:
            self.fail(str(e))

    def toggle_monitor(self):
        if self.monitor.isActive():
            self.monitor.stop()
            self.live_toggle.setText(self.t('Начать мониторинг'))
            self.live_previous = None
            return
        self.live_previous = None
        self.live_view.clear()
        self.monitor.start()
        self.live_toggle.setText(self.t('Остановить мониторинг'))
        self.monitor_tick()

    def monitor_tick(self):
        if self.worker is not None and self.worker.isRunning():
            return
        self.launch(live_sample, self.monitor_result)

    def monitor_result(self, sample):
        if not self.monitor.isActive():
            return
        if self.live_previous is None:
            self.live_view.appendPlainText(sample['created_at'] + self.t(' — исходный снимок'))
        else:
            delta = compare(self.live_previous, sample)
            for r in delta['rows']:
                self.live_view.appendPlainText(f"{sample['created_at']} | {r['category']} | {self.t(r['change'])} | {r['detail']}")
        for key, section in sample['sections'].items():
            if section['status'] != 'ok':
                self.live_view.appendPlainText(key + self.t(' недоступен: ') + section.get('error', ''))
        self.live_previous = sample
        self.status.setText(self.t('Мониторинг активен. Последний опрос: ') + sample['created_at'])

    def save(self):
        if not self.report:
            return
        choice = QMessageBox.question(self, self.t('Конфиденциальность'), self.t('Отчёт может содержать имена пользователей, пути и IP-адреса. Сохранить локально?'))
        if choice != QMessageBox.StandardButton.Yes:
            return
        path, fmt = QFileDialog.getSaveFileName(self, self.t('Сохранить отчёт'), 'wintrace-report', 'JSON (*.json);;HTML (*.html)')
        if path:
            try:
                if fmt.startswith('HTML') or path.lower().endswith('.html'):
                    export_html(self.report, path if path.lower().endswith('.html') else path + '.html')
                else:
                    export_report(self.report, path if path.lower().endswith('.json') else path + '.json')
                self.status.setText(self.t('Отчёт сохранён локально.'))
            except OSError as e:
                self.fail(str(e))

    def closeEvent(self, event):
        if self.worker is not None and self.worker.isRunning() or (self.update_worker is not None and self.update_worker.isRunning()):
            QMessageBox.information(self, self.t('Проверка выполняется'), self.t('Закройте окно после завершения проверки.'))
            event.ignore()
        else:
            self.monitor.stop()
            self.update_timer.stop()
            event.accept()

def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    app.setStyleSheet(STYLE)
    app.setWindowIcon(QIcon(str(Path(__file__).parent / 'assets' / 'wintrace.ico')))
    if '--smoke-test' in sys.argv:
        window=Window(preferences=settings.DEFAULTS,start_updates=False)
        assert not window.windowIcon().isNull(), 'Missing bundled icon'
        assert not QPixmap(str(Path(__file__).parent/'assets'/'logo.png')).isNull(), 'Missing bundled logo'
        assert window.pages.count()==6, 'Missing page'
        window.show(); app.processEvents(); window.close(); return
    window = Window()
    window.show()
    sys.exit(app.exec())
