"""Light-first SecureConnect Enterprise desktop and its authentication flow."""

import argparse
import base64
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from uuid import uuid4

from PySide6.QtCore import QPropertyAnimation, QRectF, QSettings, QSize, Qt, QTimer
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QFrame, QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow,
    QMenu, QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from . import __version__
from .enterprise_config import Deployment
from .enterprise_worker import EnterpriseWorker

LIGHT = ("#FFFFFF", "#F8FAFC", "#F1F5F9", "#059669", "#10B981", "#1E293B", "#64748B", "#E2E8F0", "#DCFCE7", "#B42318")
DARK = ("#151D2B", "#181F2D", "#202A39", "#32C99B", "#10B981", "#E2E8F0", "#A2B0C5", "#354052", "#203D35", "#FFAB9D")


def stylesheet(colors):
    white, surface, sidebar, accent, mint, text, muted, border, outgoing, error = colors
    return f"""
QWidget {{ color: {text}; background: {white}; font: 10pt 'Segoe UI'; }}
QFrame#rail, QFrame#soft, QWidget#auth {{ background: {surface}; }}
QFrame#sidebar {{ background: {sidebar}; border-right: 1px solid {border}; }}
QFrame#card, QFrame#header, QFrame#composer {{ background: {white}; border: 1px solid {border}; border-radius: 14px; }}
QFrame#header {{ border: 0; border-bottom: 1px solid {border}; border-radius: 0; }}
QFrame#incoming {{ background: {sidebar}; border-radius: 13px; }}
QFrame#outgoing {{ background: {outgoing}; border-radius: 13px; }}
QLabel, QCheckBox {{ background: transparent; }}
QLabel#brand {{ font-weight: 750; font-size: 12pt; }}
QLabel#title {{ font-weight: 750; font-size: 25pt; }}
QLabel#heading {{ font-weight: 700; font-size: 17pt; }}
QLabel#strong {{ font-weight: 650; }}
QLabel#muted, QLabel#minor {{ color: {muted}; }}
QLabel#minor {{ font-size: 9pt; }}
QLabel#error {{ color: {error}; }}
QLabel#green {{ color: {accent}; font-weight: 650; }}
QCheckBox::indicator {{ width: 15px; height: 15px; border: 1px solid {muted}; border-radius: 4px; background: {white}; }}
QCheckBox::indicator:checked {{ background: {accent}; border-color: {accent}; }}
QLineEdit, QPlainTextEdit, QComboBox {{ background: {surface}; border: 1px solid {border}; border-radius: 9px;
 padding: 9px 10px; selection-background-color: {outgoing}; selection-color: {text}; }}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{ border-color: {accent}; }}
QComboBox::drop-down {{ border: 0; width: 24px; }}
QPushButton {{ background: {white}; border: 1px solid {border}; border-radius: 8px; padding: 8px 12px; font-weight: 600; }}
QPushButton:hover {{ background: {surface}; border-color: {accent}; }}
QPushButton:focus {{ border-color: {accent}; }}
QPushButton#accent {{ background: #047857; border-color: #047857; color: #FFFFFF; }}
QPushButton#accent:hover {{ background: #059669; border-color: #059669; }}
QPushButton#accent:disabled {{ background: {sidebar}; border-color: {border}; color: {muted}; }}
QPushButton#link, QPushButton#tool {{ background: transparent; border-color: transparent; color: {accent}; }}
QPushButton#link:hover, QPushButton#tool:hover, QPushButton#tool:checked {{ background: {outgoing}; }}
QPushButton#tool:disabled, QPushButton#link:disabled {{ color: {muted}; }}
QListWidget {{ background: transparent; border: 0; outline: 0; }}
QListWidget::item {{ background: transparent; border-radius: 10px; margin: 2px; color: {text}; }}
QListWidget::item:hover {{ background: {surface}; }}
QListWidget::item:selected {{ background: {outgoing}; color: {text}; }}
QScrollArea, QWidget#messages {{ background: {white}; border: 0; }}
QScrollBar:vertical {{ background: transparent; width: 8px; }}
QScrollBar::handle:vertical {{ background: {border}; min-height: 24px; border-radius: 4px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QMenu {{ background: {white}; border: 1px solid {border}; padding: 4px; }}
QMenu::item {{ padding: 7px 20px; }} QMenu::item:selected {{ background: {outgoing}; }}
QProgressBar {{ background: {sidebar}; border: 0; border-radius: 3px; text-align: center; }}
QProgressBar::chunk {{ background: {mint}; border-radius: 3px; }}
"""


def text(value="", style="", wrap=False):
    label = QLabel(value)
    label.setObjectName(style)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(wrap)
    return label


def button(value, handler, style=""):
    result = QPushButton(value)
    result.setObjectName(style)
    result.setCursor(Qt.CursorShape.PointingHandCursor)
    result.clicked.connect(handler)
    return result


def entry(placeholder, password=False):
    result = QLineEdit()
    result.setPlaceholderText(placeholder)
    result.setAccessibleName(placeholder)
    if password:
        result.setEchoMode(QLineEdit.EchoMode.Password)
        result.setMaxLength(128)
    return result


def mark(size=44, email_art=False):
    bitmap = QPixmap(size * 2, size * 2)
    bitmap.setDevicePixelRatio(2)
    bitmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(bitmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.scale(size / 48, size / 48)
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#DCFCE7" if email_art else "#047857"))
    painter.drawRoundedRect(QRectF(1, 1, 46, 46), 13, 13)
    color = QColor("#047857" if email_art else "#FFFFFF")
    painter.setPen(QPen(color, 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    if email_art:
        painter.drawRoundedRect(QRectF(10, 14, 28, 20), 4, 4)
        path = QPainterPath()
        path.moveTo(11, 16)
        path.lineTo(24, 26)
        path.lineTo(37, 16)
        painter.drawPath(path)
    else:
        path = QPainterPath()
        path.moveTo(24, 9)
        path.cubicTo(28, 12, 34, 13, 36, 14)
        path.lineTo(36, 24)
        path.cubicTo(36, 31, 31, 35, 24, 39)
        path.cubicTo(17, 35, 12, 31, 12, 24)
        path.lineTo(12, 14)
        path.cubicTo(16, 13, 20, 12, 24, 9)
        painter.drawPath(path)
        painter.drawLine(18, 24, 22, 28)
        painter.drawLine(22, 28, 30, 19)
    painter.end()
    return bitmap


def navigation_icon(section):
    bitmap = QPixmap(44, 44)
    bitmap.setDevicePixelRatio(2)
    bitmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(bitmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(QColor("#087B5A"), 1.45, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    if section == "Chats":
        line = QPainterPath()
        line.moveTo(5, 3)
        line.lineTo(17, 3)
        line.quadTo(20, 3, 20, 6)
        line.lineTo(20, 13)
        line.quadTo(20, 16, 17, 16)
        line.lineTo(9, 16)
        line.lineTo(4, 20)
        line.lineTo(4, 15)
        line.quadTo(2, 14, 2, 12)
        line.lineTo(2, 6)
        line.quadTo(2, 3, 5, 3)
        painter.drawPath(line)
        painter.drawLine(7, 8, 15, 8)
        painter.drawLine(7, 12, 12, 12)
    elif section in ("Contacts", "Groups", "Profile"):
        painter.drawEllipse(QRectF(7, 3, 8, 8))
        painter.drawArc(QRectF(4, 13, 14, 11), 0, 180 * 16)
        if section == "Groups":
            painter.drawArc(QRectF(13, 5, 7, 7), -75 * 16, 140 * 16)
            painter.drawArc(QRectF(14, 14, 8, 10), 0, 95 * 16)
        elif section == "Profile":
            painter.drawEllipse(QRectF(1, 1, 20, 20))
    elif section == "Departments":
        painter.drawRoundedRect(QRectF(4, 3, 14, 16), 2, 2)
        for x in (8, 14):
            for y in (7, 11, 15):
                painter.drawPoint(x, y)
    else:
        painter.drawEllipse(QRectF(7, 7, 8, 8))
        painter.drawEllipse(QRectF(3, 3, 16, 16))
        for x1, y1, x2, y2 in ((11, 1, 11, 3), (11, 19, 11, 21), (1, 11, 3, 11), (19, 11, 21, 11),
                               (4, 4, 6, 6), (16, 16, 18, 18), (4, 18, 6, 16), (16, 6, 18, 4)):
            painter.drawLine(x1, y1, x2, y2)
    painter.end()
    return QIcon(bitmap)


def avatar(item, size=42):
    result = QLabel()
    result.setFixedSize(size, size)
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.setDevicePixelRatio(2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    clip = QPainterPath()
    clip.addEllipse(QRectF(0, 0, size, size))
    painter.setClipPath(clip)
    name = display_name(item)
    letters = "".join(part[0].upper() for part in name.split()[:2]) or "?"
    index = sum(map(ord, name)) % 4
    colors = (("#DCFCE7", "#047857"), ("#DBEAFE", "#1D4ED8"), ("#F3E8FF", "#7E22CE"), ("#FEF3C7", "#92400E"))
    source = QPixmap()
    encoded = item.get("avatar")
    if encoded:
        try:
            source.loadFromData(base64.b64decode(encoded, validate=True), "PNG")
        except ValueError:
            pass
    if source.isNull():
        painter.fillRect(0, 0, size, size, QColor(colors[index][0]))
        painter.setPen(QColor(colors[index][1]))
        font = painter.font()
        font.setPixelSize(round(size * .35))
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(QRectF(0, 0, size, size), Qt.AlignmentFlag.AlignCenter, letters)
    else:
        painter.drawPixmap(0, 0, size, size, source)
    painter.end()
    result.setPixmap(pixmap)
    return result


def display_name(item):
    if item.get("kind") in ("group", "channel"):
        return item.get("title", "Group")
    return " ".join(part for part in (item.get("first"), item.get("last")) if part) or item.get("email") or item.get("name", "")


class Composer(QPlainTextEdit):
    def __init__(self, send, attach):
        super().__init__()
        self.send, self.attach = send, attach
        self.setAcceptDrops(True)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key.Key_Enter, Qt.Key.Key_Return) and event.modifiers() == Qt.KeyboardModifier.NoModifier:
            self.send()
        else:
            super().keyPressEvent(event)

    def insertFromMimeData(self, source):
        files = [url.toLocalFile() for url in source.urls() if url.isLocalFile()] if source.hasUrls() else []
        if files:
            self.attach(files)
        else:
            super().insertFromMimeData(source)


class EnterpriseWindow(QMainWindow):
    def __init__(self, deployment, data_dir, settings, *, start_worker=True):
        super().__init__()
        self.settings = settings
        self.data_dir = Path(data_dir)
        self.setWindowTitle("SecureConnect Enterprise")
        self.resize(1100, 730)
        self.setMinimumSize(680, 550)
        self.setWindowIcon(QIcon(mark()))
        self.profile, self.contacts, self.departments = {}, {}, []
        self.view, self.peer, self.mode = [], None, "Chats"
        self.online = self.ready = self.closing = False
        self.navigation = {}
        self.jobs = {}
        self.enrollment_state, self.resend_at = "", 0
        self.theme = self.settings.value("theme", "Light", type=str)
        self.pages = QStackedWidget()
        self.setCentralWidget(self.pages)
        self.make_welcome()
        self.make_login()
        self.make_registration()
        self.make_enrollment()
        self.make_chat()
        self.worker = EnterpriseWorker(deployment, self.data_dir, self)
        self.worker.event.connect(self.on_event)
        self.worker.finished.connect(self.worker_finished)
        self.poller = QTimer(self, interval=1000)
        self.poller.timeout.connect(self.poll_enrollment)
        self.apply_theme()
        self.login_email.setText(self.settings.value("email", "", type=str))
        self.remember.setChecked(bool(self.login_email.text()))
        self.pages.setCurrentWidget(self.login_page)
        if start_worker:
            self.worker.start()

    def apply_theme(self):
        QApplication.instance().setStyleSheet(stylesheet(DARK if self.theme == "Dark" else LIGHT))

    def switch(self, target):
        if target is self.pages.currentWidget():
            return
        self.pages.setCurrentWidget(target)
        transition = QGraphicsOpacityEffect(target)
        target.setGraphicsEffect(transition)
        animation = QPropertyAnimation(transition, b"opacity", transition)
        animation.setDuration(160)
        animation.setStartValue(0.65)
        animation.setEndValue(1.0)
        animation.finished.connect(lambda: target.setGraphicsEffect(None))
        animation.start()

    def auth_card(self, envelope=False):
        page = QWidget()
        page.setObjectName("auth")
        root = QVBoxLayout(page)
        root.setContentsMargins(24, 14, 24, 14)
        root.addStretch()
        box = QFrame()
        box.setObjectName("card")
        box.setMaximumWidth(480)
        box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        shadow = QGraphicsDropShadowEffect(box)
        shadow.setBlurRadius(35)
        shadow.setOffset(0, 7)
        shadow.setColor(QColor(15, 23, 42, 23))
        box.setGraphicsEffect(shadow)
        body = QVBoxLayout(box)
        body.setContentsMargins(30, 24, 30, 24)
        body.setSpacing(10)
        brand = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(mark(41, envelope))
        brand.addWidget(logo)
        brand.addWidget(text("SecureConnect Enterprise", "brand"))
        brand.addStretch()
        body.addLayout(brand)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(box, 4)
        row.addStretch(1)
        root.addLayout(row)
        root.addStretch()
        self.pages.addWidget(page)
        return page, body

    def make_welcome(self):
        self.welcome_page, card = self.auth_card()
        card.addWidget(text("Secure conversations.\nConnected teams.", "title", True))
        card.addWidget(text("Private messaging and file sharing for your workspace.", "muted", True))
        card.addWidget(button("Sign in", lambda: self.switch(self.login_page), "accent"))
        card.addWidget(button("Create account", lambda: self.switch(self.register_page)))

    def make_login(self):
        self.login_page, card = self.auth_card()
        card.addSpacing(6)
        card.addWidget(text("Sign in", "title"))
        self.login_email = entry("Email address")
        self.login_password = entry("Password", True)
        card.addWidget(text("Email address", "strong"))
        card.addWidget(self.login_email)
        card.addWidget(text("Password", "strong"))
        password_row = QHBoxLayout()
        password_row.addWidget(self.login_password, 1)
        self.show_password = button("Show", self.toggle_password, "tool")
        self.show_password.setAccessibleName("Show password")
        password_row.addWidget(self.show_password)
        card.addLayout(password_row)
        options = QHBoxLayout()
        self.remember = QCheckBox("Remember me")
        self.remember.setToolTip("Remember your email address on this Windows profile.")
        options.addWidget(self.remember)
        options.addStretch()
        options.addWidget(button("Forgot password?", self.forgot_password, "link"))
        card.addLayout(options)
        self.login_error = text(style="error", wrap=True)
        self.login_error.hide()
        card.addWidget(self.login_error)
        self.sign_in_button = button("Sign in", self.sign_in, "accent")
        card.addWidget(self.sign_in_button)
        card.addWidget(button("Create account", lambda: self.switch(self.register_page), "link"))
        self.login_email.returnPressed.connect(self.login_password.setFocus)
        self.login_password.returnPressed.connect(self.sign_in)

    def make_registration(self):
        self.register_page, card = self.auth_card()
        card.addWidget(text("Create account", "title"))
        form = QFormLayout()
        form.setVerticalSpacing(9)
        self.reg_name = entry("Full name")
        self.reg_email = entry("Email address")
        self.reg_password = entry("Password", True)
        self.reg_confirm = entry("Confirm password", True)
        for caption, widget in (("Full name", self.reg_name), ("Email address", self.reg_email),
                                ("Password", self.reg_password), ("Confirm password", self.reg_confirm)):
            form.addRow(text(caption), widget)
        card.addLayout(form)
        self.reg_error = text(style="error", wrap=True)
        self.reg_error.hide()
        card.addWidget(self.reg_error)
        self.register_button = button("Create account", self.register, "accent")
        card.addWidget(self.register_button)
        card.addWidget(button("Already have an account? Sign in", lambda: self.switch(self.login_page), "link"))
        self.reg_confirm.returnPressed.connect(self.register)

    def make_enrollment(self):
        self.enroll_page, card = self.auth_card(envelope=True)
        self.enroll_title = text("Check your email", "title", True)
        self.enroll_email = text(style="strong", wrap=True)
        self.enroll_note = text(style="muted", wrap=True)
        self.enroll_error = text(style="error", wrap=True)
        card.addWidget(self.enroll_title)
        card.addWidget(self.enroll_email)
        card.addWidget(self.enroll_note)
        card.addWidget(self.enroll_error)
        self.resend_button = button("Resend verification email", lambda: self.request("resend"))
        self.change_email_button = button("Change email address", self.change_email, "link")
        self.continue_button = button("Back to sign in", self.leave_enrollment, "accent")
        for control in (self.resend_button, self.change_email_button, self.continue_button):
            card.addWidget(control)

    def make_chat(self):
        self.chat_page = QWidget()
        outer = QHBoxLayout(self.chat_page)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        rail = QFrame(objectName="rail")
        rail.setFixedWidth(66)
        nav = QVBoxLayout(rail)
        nav.setContentsMargins(9, 15, 9, 14)
        logo = QLabel()
        logo.setPixmap(mark(42))
        nav.addWidget(logo, alignment=Qt.AlignmentFlag.AlignHCenter)
        nav.addSpacing(12)
        for section in ("Chats", "Contacts", "Groups", "Departments"):
            control = button("", lambda checked=False, section=section: self.change_mode(section), "tool")
            control.setIcon(navigation_icon(section))
            control.setIconSize(QSize(22, 22))
            control.setAccessibleName(section)
            control.setToolTip(section)
            control.setCheckable(True)
            control.setFixedHeight(42)
            self.navigation[section] = control
            nav.addWidget(control)
        nav.addStretch()
        for tooltip, handler in (("Settings", self.settings_dialog), ("Profile", self.profile_dialog)):
            control = button("", handler, "tool")
            control.setIcon(navigation_icon(tooltip))
            control.setIconSize(QSize(22, 22))
            control.setAccessibleName(tooltip)
            control.setToolTip(tooltip)
            nav.addWidget(control)
        outer.addWidget(rail)
        sidebar = QFrame(objectName="sidebar")
        sidebar.setMinimumWidth(255)
        sidebar.setMaximumWidth(330)
        menu = QVBoxLayout(sidebar)
        menu.setContentsMargins(14, 15, 14, 12)
        top = QHBoxLayout()
        self.sidebar_title = text("Chats", "heading")
        top.addWidget(self.sidebar_title, 1)
        add = button("＋", self.new_conversation, "tool")
        add.setAccessibleName("New conversation")
        add.setToolTip("New conversation")
        top.addWidget(add)
        menu.addLayout(top)
        self.search = entry("Search colleagues or chats")
        self.search.textChanged.connect(self.fill_contacts)
        menu.addWidget(self.search)
        filters = QHBoxLayout()
        self.filter = QComboBox()
        self.filter.addItems(["All", "Unread", "Groups"])
        self.filter.currentTextChanged.connect(self.fill_contacts)
        filters.addWidget(self.filter, 1)
        filters.addWidget(button("New group", self.group_dialog))
        menu.addLayout(filters)
        self.contact_list = QListWidget()
        self.contact_list.setAccessibleName("Conversations")
        self.contact_list.currentItemChanged.connect(self.select_item)
        menu.addWidget(self.contact_list, 1)
        self.network = text("Connecting…", "minor")
        menu.addWidget(self.network)
        outer.addWidget(sidebar)

        chat = QVBoxLayout()
        chat.setContentsMargins(0, 0, 0, 14)
        chat.setSpacing(0)
        header = QFrame(objectName="header")
        row = QHBoxLayout(header)
        row.setContentsMargins(18, 12, 16, 12)
        self.header_face = QLabel()
        self.header_face.setFixedSize(42, 42)
        row.addWidget(self.header_face)
        names = QVBoxLayout()
        names.setSpacing(2)
        self.chat_title = text("Messages", "heading")
        self.chat_status = text("", "minor", True)
        names.addWidget(self.chat_title)
        names.addWidget(self.chat_status)
        row.addLayout(names, 1)
        self.verify_button = button("Verify identity", self.verify_identity, "tool")
        self.verify_button.hide()
        row.addWidget(self.verify_button)
        self.chat_more = button("⋯", self.options, "tool")
        self.chat_more.setAccessibleName("Conversation options")
        row.addWidget(self.chat_more)
        chat.addWidget(header)
        self.banner = text(style="error", wrap=True)
        self.banner.setContentsMargins(17, 8, 17, 4)
        self.banner.hide()
        chat.addWidget(self.banner)
        self.older = button("Load older messages", lambda: self.request("older", self.peer), "link")
        self.older.hide()
        chat.addWidget(self.older, alignment=Qt.AlignmentFlag.AlignHCenter)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.message_panel = QWidget(objectName="messages")
        self.messages = QVBoxLayout(self.message_panel)
        self.messages.setContentsMargins(19, 16, 19, 16)
        self.messages.setSpacing(10)
        self.messages.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.scroll.setWidget(self.message_panel)
        chat.addWidget(self.scroll, 1)
        self.compose_area = QFrame(objectName="composer")
        compose = QHBoxLayout(self.compose_area)
        compose.setContentsMargins(8, 5, 8, 5)
        self.attachment_button = button("＋", self.choose_files, "tool")
        self.attachment_button.setAccessibleName("Share files")
        self.attachment_button.setToolTip("Share files")
        compose.addWidget(self.attachment_button)
        self.composer = Composer(self.send, self.stage_files)
        self.composer.setAccessibleName("Type a message")
        self.composer.setPlaceholderText("Type a message…")
        self.composer.setFixedHeight(51)
        self.composer.textChanged.connect(self.refresh_composer)
        compose.addWidget(self.composer, 1)
        self.send_button = button("Send", self.send, "accent")
        compose.addWidget(self.send_button)
        self.progress = QProgressBar()
        self.progress.hide()
        self.cancel_transfer = button("Cancel", self.cancel_current_transfer, "link")
        self.cancel_transfer.hide()
        transfer = QHBoxLayout()
        transfer.setContentsMargins(17, 0, 17, 0)
        transfer.addWidget(self.progress, 1)
        transfer.addWidget(self.cancel_transfer)
        chat.addLayout(transfer)
        inset = QHBoxLayout()
        inset.setContentsMargins(16, 2, 16, 0)
        inset.addWidget(self.compose_area)
        chat.addLayout(inset)
        outer.addLayout(chat, 1)
        self.pages.addWidget(self.chat_page)
        self.navigation["Chats"].setChecked(True)
        self.refresh_chat()

    def show_message(self, widget, message):
        widget.setText(message)
        widget.setVisible(bool(message))

    def request(self, action, *args):
        if self.ready:
            self.worker.submit(action, *args)
            return True
        reason = "SecureConnect could not start the connection. Check your deployment setup."
        if not self.login_error.text():
            self.show_message(self.login_error, reason)
        if self.pages.currentWidget() is self.register_page:
            self.show_message(self.reg_error, self.login_error.text())
        return False

    def toggle_password(self):
        hidden = self.login_password.echoMode() == QLineEdit.EchoMode.Password
        self.login_password.setEchoMode(QLineEdit.EchoMode.Normal if hidden else QLineEdit.EchoMode.Password)
        self.show_password.setText("Hide" if hidden else "Show")
        self.show_password.setAccessibleName("Hide password" if hidden else "Show password")

    def sign_in(self):
        address = self.login_email.text().strip()
        password = self.login_password.text()
        if not address or not password:
            self.show_message(self.login_error, "Enter your email address and password.")
            return
        self.settings.setValue("email", address if self.remember.isChecked() else "")
        self.show_message(self.login_error, "")
        if self.request("login", address, password):
            self.sign_in_button.setEnabled(False)
            self.sign_in_button.setText("Signing in…")

    def register(self):
        fields = {"full_name": self.reg_name.text().strip(), "email": self.reg_email.text().strip(), "password": self.reg_password.text()}
        if not all(fields.values()):
            self.show_message(self.reg_error, "Complete all four fields to continue.")
        elif fields["password"] != self.reg_confirm.text():
            self.show_message(self.reg_error, "The passwords must match.")
        elif len(fields["password"]) < 12:
            self.show_message(self.reg_error, "Use at least 12 characters for your password.")
        else:
            self.show_message(self.reg_error, "")
            if self.request("register", fields):
                self.register_button.setEnabled(False)
                self.register_button.setText("Creating account…")

    def forgot_password(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Reset your password")
        dialog.setMinimumWidth(380)
        form = QVBoxLayout(dialog)
        form.setContentsMargins(20, 18, 20, 18)
        form.addWidget(text("Forgot password?", "heading"))
        form.addWidget(text("Enter your email address to request a reset link.", "muted", True))
        address = entry("Email address")
        address.setText(self.login_email.text())
        form.addWidget(address)
        send = button("Send reset link", dialog.accept, "accent")
        form.addWidget(send)
        address.returnPressed.connect(dialog.accept)
        if dialog.exec() and address.text().strip():
            self.request("forgot", address.text().strip())

    def poll_enrollment(self):
        if self.pages.currentWidget() is not self.enroll_page:
            return
        wait = max(0, round(self.resend_at - time.monotonic()))
        self.resend_button.setText(f"Resend in {wait}s" if wait else "Resend verification email")
        self.resend_button.setEnabled(wait == 0)
        if self.enrollment_state in ("", "unverified", "pending"):
            self.request("poll")

    def change_email(self):
        value, ok = QInputDialog.getText(self, "Change email address", "New email address")
        if ok and value.strip():
            self.request("change_email", value)

    def leave_enrollment(self):
        self.login_email.setText(self.enroll_email.text())
        self.poller.stop()
        self.request("leave_enrollment")
        self.switch(self.login_page)
        self.login_password.setFocus()

    def enrollment(self, result):
        self.reg_password.clear()
        self.reg_confirm.clear()
        self.login_password.clear()
        self.enrollment_state = "unverified"
        self.enroll_title.setText("Check your email")
        self.enroll_email.setText(result["email"])
        self.enroll_note.setText("Open the verification email and confirm your address in the browser. This screen updates automatically."
                                 if result["sent"] else "You can request another verification email from this screen.")
        self.show_message(self.enroll_error, result.get("error", ""))
        self.resend_at = time.monotonic() + result.get("retry_after", 0)
        self.resend_button.show()
        self.change_email_button.show()
        self.continue_button.setText("Back to sign in")
        self.switch(self.enroll_page)
        self.poll_enrollment()
        self.poller.start()

    def on_event(self, kind, value):
        if kind == "worker_ready":
            self.ready = True
            self.request("departments")
        elif kind == "departments":
            self.departments = value.get("departments", [])
        elif kind == "enrollment":
            self.reset_buttons()
            self.enrollment(value)
        elif kind == "enrollment_state":
            if self.pages.currentWidget() is not self.enroll_page or value["state"] == self.enrollment_state:
                return
            self.enrollment_state = value["state"]
            if value["state"] in ("active", "pending"):
                self.enroll_title.setText("Email successfully verified")
                self.enroll_note.setText("Your account is ready. Sign in to open your workspace." if value["state"] == "active"
                                         else "Your organization still needs to approve your membership. You can sign in once it does.")
                self.show_message(self.enroll_error, "")
                self.resend_button.hide()
                self.change_email_button.hide()
                self.continue_button.setText("Continue to sign in")
                if value["state"] == "active":
                    self.poller.stop()
        elif kind in ("profile",):
            self.profile = value
        elif kind == "state":
            self.online = value["state"] == "online"
            self.connection = value if self.online else getattr(self, "connection", {})
            self.network.setText("●  Connected" if self.online else "○  Reconnecting…")
            if self.online:
                self.reset_buttons()
                self.login_password.clear()
                self.switch(self.chat_page)
            self.refresh_chat()
        elif kind == "directory":
            self.contacts = {item["name"]: item for item in value}
            self.fill_contacts()
            self.refresh_chat()
        elif kind == "conversation" and value["peer"] == self.peer:
            self.view = value["messages"]
            self.older.setVisible(value["older"])
            self.render_messages()
        elif kind == "queued" and value == self.peer:
            self.composer.clear()
        elif kind == "room_saved":
            self.open_peer(value)
        elif kind == "transfer":
            self.transfer_event(value)
        elif kind == "signed_out":
            self.online = False
            self.profile, self.contacts, self.view, self.peer = {}, {}, [], None
            self.composer.clear()
            self.fill_contacts()
            self.render_messages()
            self.reset_buttons()
            self.show_message(self.login_error, value)
            self.switch(self.login_page)
        elif kind == "problem":
            action, message = value
            self.reset_buttons()
            target = self.reg_error if self.pages.currentWidget() is self.register_page else (
                self.enroll_error if self.pages.currentWidget() is self.enroll_page else
                self.banner if self.pages.currentWidget() is self.chat_page else self.login_error)
            if action == "configuration":
                message = "The secure connection could not be configured. Contact your administrator."
            self.show_message(target, message)
        elif kind == "error":
            self.show_message(self.banner, value)
        elif kind == "forgot":
            self.show_message(self.login_error, value["message"])

    def reset_buttons(self):
        self.sign_in_button.setEnabled(True)
        self.sign_in_button.setText("Sign in")
        self.register_button.setEnabled(True)
        self.register_button.setText("Create account")

    def change_mode(self, mode):
        self.mode = mode
        self.sidebar_title.setText(mode)
        for section, control in self.navigation.items():
            control.setChecked(section == mode)
        self.filter.setVisible(mode == "Chats")
        self.fill_contacts()

    def fill_contacts(self):
        if not hasattr(self, "contact_list"):
            return
        self.contact_list.blockSignals(True)
        self.contact_list.clear()
        query = self.search.text().strip().casefold()
        filter_value = self.filter.currentText() if self.mode == "Chats" else "All"
        items = sorted(self.contacts.values(), key=lambda item: (bool(item.get("pinned")), item.get("time", ""),
                       display_name(item).casefold()), reverse=True)
        for contact in items:
            kind = contact.get("kind", "direct")
            if ((self.mode == "Contacts" and kind != "direct") or (self.mode == "Groups" and kind != "group")
                    or (self.mode == "Departments" and kind != "channel") or contact.get("archived")
                    or (filter_value == "Unread" and not contact.get("unread")) or (filter_value == "Groups" and kind == "direct")):
                continue
            matches = " ".join(str(part or "") for part in (display_name(contact), contact.get("email"), contact.get("department"), contact.get("title")))
            if query not in matches.casefold():
                continue
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, contact["name"])
            item.setData(Qt.ItemDataRole.AccessibleTextRole, display_name(contact))
            item.setSizeHint(QSize(0, 66))
            self.contact_list.addItem(item)
            tile = QWidget()
            tile.setStyleSheet("background: transparent;")
            row = QHBoxLayout(tile)
            row.setContentsMargins(8, 5, 8, 5)
            row.addWidget(avatar(contact, 39))
            names = QVBoxLayout()
            names.setSpacing(2)
            names.addWidget(text(display_name(contact), "strong"))
            detail = contact.get("preview") or ("Online" if contact.get("online") else (contact.get("department") or "Offline"))
            if kind != "direct" and not contact.get("preview"):
                detail = f"{len(contact.get('manifest', {}).get('members', []))} members"
            names.addWidget(text(detail, "minor"))
            row.addLayout(names, 1)
            if contact.get("unread"):
                details = QVBoxLayout()
                details.addWidget(text(str(contact["unread"]), "green"))
                row.addLayout(details)
            if contact.get("time"):
                moment = datetime.fromisoformat(contact["time"]).astimezone()
                row.addWidget(text(moment.strftime("%H:%M" if moment.date() == datetime.now().date() else "%d %b"), "minor"))
            self.contact_list.setItemWidget(item, tile)
            if contact["name"] == self.peer:
                self.contact_list.setCurrentItem(item)
        self.contact_list.blockSignals(False)

    def select_item(self, item, _):
        if item:
            self.open_peer(item.data(Qt.ItemDataRole.UserRole))

    def open_peer(self, name):
        if name not in self.contacts:
            return
        self.peer = name
        self.view = []
        self.older.hide()
        self.banner.hide()
        self.render_messages()
        self.refresh_chat()
        self.request("select", name)

    def new_conversation(self):
        self.change_mode("Contacts")
        self.search.setFocus()

    def refresh_chat(self):
        item = self.contacts.get(self.peer, {})
        self.chat_title.setText(display_name(item) if item else "Messages")
        self.header_face.setVisible(bool(item))
        if item:
            self.header_face.setPixmap(avatar(item).pixmap())
        direct = item.get("kind") == "direct"
        self.verify_button.setVisible(bool(item) and direct and item.get("trust") == "unverified")
        self.verify_button.setEnabled(self.online)
        status = []
        if item and direct:
            status.append("Online" if self.online and item.get("online") else "Offline")
            if item.get("department"):
                status.append(item["department"])
        elif item:
            status.append(f"{len(item['manifest']['members'])} members")
        if item.get("trust") == "verified":
            status.append("End-to-end encrypted")
        elif item.get("trust") == "changed":
            status.append("Identity has changed")
        self.chat_status.setText("  ·  ".join(status))
        self.chat_more.setVisible(bool(item))
        self.refresh_composer()

    def refresh_composer(self):
        enabled = self.online and self.contacts.get(self.peer, {}).get("trust") == "verified"
        self.composer.setEnabled(enabled)
        self.attachment_button.setEnabled(enabled)
        self.send_button.setEnabled(enabled and bool(self.composer.toPlainText().strip()))

    def verify_identity(self):
        if not self.peer:
            return
        value, ok = QInputDialog.getText(self, "Verify identity", "Paste the full SHA-256 fingerprint from your colleague’s profile.")
        if ok:
            self.request("verify", self.peer, "".join(value.lower().split()).replace(":", ""))

    def send(self):
        if self.send_button.isEnabled():
            content = self.composer.toPlainText()
            self.banner.hide()
            self.request("send", self.peer, content)

    def render_messages(self):
        while self.messages.count():
            child = self.messages.takeAt(0)
            if child.widget():
                child.widget().hide()
                child.widget().deleteLater()
        if not self.view:
            prompt = "Choose a colleague or group to start a conversation." if not self.peer else "No messages yet."
            if self.contacts.get(self.peer, {}).get("trust") == "unverified":
                prompt = "Verify your colleague’s identity before exchanging messages."
            hint = text(prompt, "muted", True)
            hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.messages.addWidget(hint)
            return
        day = None
        for message in self.view:
            when = datetime.fromisoformat(message["created"]).astimezone()
            if when.date() != day:
                day = when.date()
                divider = text(when.strftime("%d %B %Y"), "minor")
                divider.setAlignment(Qt.AlignmentFlag.AlignCenter)
                self.messages.addWidget(divider)
            bubble = QFrame(objectName="outgoing" if message["mine"] else "incoming")
            bubble.setMaximumWidth(550)
            content = QVBoxLayout(bubble)
            content.setContentsMargins(12, 8, 12, 8)
            if self.contacts.get(self.peer, {}).get("kind") in ("group", "channel") and not message["mine"]:
                content.addWidget(text(display_name(self.contacts.get(message["sender"], {})), "green"))
            if message["kind"] == "file":
                content.addWidget(text(message["name"], "strong", True))
                content.addWidget(text(f"{message['size']:,} bytes · Encrypted file", "minor"))
                content.addWidget(button("Download", lambda _, item=message: self.download(item), "link"))
            else:
                value = text(message.get("text", ""), wrap=True)
                value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                content.addWidget(value)
            status = {"queued": " · Queued", "failed": " · Failed", "read": " · Read"}.get(message["status"], "")
            content.addWidget(text(when.strftime("%H:%M") + status, "minor"))
            if message.get("failure"):
                content.addWidget(text(message["failure"], "error", True))
            reactions = " ".join(message.get("reactions", {}).values())
            if reactions:
                content.addWidget(text(reactions))
            wrapper = QWidget()
            row = QHBoxLayout(wrapper)
            row.setContentsMargins(0, 0, 0, 0)
            if message["mine"]:
                row.addStretch()
            row.addWidget(bubble)
            if not message["mine"]:
                row.addStretch()
            self.messages.addWidget(wrapper)
        QTimer.singleShot(0, self.scroll_bottom)

    def scroll_bottom(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def options(self):
        item = self.contacts.get(self.peer)
        if not item:
            return
        menu = QMenu(self)
        for key, label in (("pinned", "Pin conversation"), ("muted", "Mute conversation"), ("unread", "Mark unread")):
            once = bool(item.get(key))
            caption = {"pinned": "Unpin conversation", "muted": "Unmute conversation"}.get(key, label) if once else label
            menu.addAction(caption, lambda key=key, once=once: self.request("pref", self.peer, key, not once))
        if item.get("manifest"):
            if item["manifest"]["owner"] == self.profile.get("name"):
                menu.addAction("Edit group", lambda: self.group_dialog(item))
            else:
                menu.addAction("Leave group", lambda: self.request("room_leave", self.peer))
        menu.exec(self.chat_more.mapToGlobal(self.chat_more.rect().bottomLeft()))

    def group_dialog(self, existing=None):
        if not self.online:
            self.show_message(self.banner, "Connect to your workspace before creating a group.")
            return
        initial = existing.get("manifest", {}) if existing else {}
        dialog = QDialog(self)
        dialog.setWindowTitle("Professional group")
        dialog.setMinimumWidth(450)
        form = QVBoxLayout(dialog)
        form.setContentsMargins(18, 16, 18, 16)
        form.addWidget(text("Edit professional group" if initial else "New professional group", "heading"))
        title = entry("Group name")
        title.setText(initial.get("title", ""))
        description = entry("Description")
        description.setText(initial.get("description", ""))
        form.addWidget(title)
        form.addWidget(description)
        form.addWidget(text("Choose colleagues whose identities you have verified.", "muted", True))
        roster = QListWidget()
        previous = {member["name"] for member in initial.get("members", [])}
        for name, contact in self.contacts.items():
            if contact.get("kind") != "direct" or contact.get("trust") != "verified":
                continue
            member = QListWidgetItem(display_name(contact))
            member.setData(Qt.ItemDataRole.UserRole, name)
            member.setFlags(member.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            member.setCheckState(Qt.CheckState.Checked if name in previous else Qt.CheckState.Unchecked)
            roster.addItem(member)
        form.addWidget(roster)
        form.addWidget(button("Save group", dialog.accept, "accent"))
        if dialog.exec():
            members = [roster.item(index).data(Qt.ItemDataRole.UserRole) for index in range(roster.count())
                       if roster.item(index).checkState() == Qt.CheckState.Checked]
            draft = {"id": initial.get("id"), "title": title.text().strip(), "description": description.text().strip(),
                     "kind": initial.get("kind", "group"), "department": initial.get("department", ""),
                     "announcement": initial.get("announcement", False), "members": members}
            self.request("room_save", draft)

    def choose_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, "Share files")
        if files:
            self.stage_files(files)

    def stage_files(self, files):
        if not self.attachment_button.isEnabled():
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Share files")
        body = QVBoxLayout(dialog)
        body.addWidget(text(f"Share with {display_name(self.contacts[self.peer])}", "heading"))
        for name in files:
            body.addWidget(text(Path(name).name, wrap=True))
        body.addWidget(button("Send files", dialog.accept, "accent"))
        if dialog.exec():
            for path in files:
                job = uuid4().hex
                self.jobs[job] = ("upload", self.peer, path)
                self.request("upload", job, self.peer, path)

    def download(self, message):
        path, _ = QFileDialog.getSaveFileName(self, "Download encrypted attachment", message["name"])
        if path:
            job = uuid4().hex
            self.jobs[job] = ("download", message, path)
            self.request("download", job, message, path)

    def cancel_current_transfer(self):
        if self.jobs:
            self.request("cancel_transfer", next(reversed(self.jobs)))

    def transfer_event(self, value):
        if value["state"] == "active":
            self.progress.setValue(int(100 * value["bytes"] / value["size"]))
            self.progress.show()
            self.cancel_transfer.show()
        else:
            self.jobs.pop(value["id"], None)
            self.progress.setVisible(bool(self.jobs))
            self.cancel_transfer.setVisible(bool(self.jobs))
            if value["state"] == "failed":
                self.show_message(self.banner, value["error"])

    def settings_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Settings")
        body = QVBoxLayout(dialog)
        body.setContentsMargins(20, 16, 20, 16)
        body.addWidget(text("Settings", "heading"))
        form = QFormLayout()
        themes = QComboBox()
        themes.addItems(["Light", "Dark"])
        themes.setCurrentText(self.theme)
        form.addRow("Appearance", themes)
        body.addLayout(form)
        body.addWidget(button("Apply", dialog.accept, "accent"))
        if dialog.exec():
            self.theme = themes.currentText()
            self.settings.setValue("theme", self.theme)
            self.apply_theme()

    def profile_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Profile")
        dialog.setMinimumWidth(440)
        body = QVBoxLayout(dialog)
        body.setContentsMargins(20, 16, 20, 16)
        body.addWidget(avatar(self.profile, 58))
        body.addWidget(text(display_name(self.profile), "heading"))
        body.addWidget(text(self.profile.get("email", ""), "muted"))
        fingerprint = getattr(self, "connection", {}).get("fingerprint", "")
        if fingerprint:
            body.addWidget(text("Your security fingerprint", "strong"))
            box = QLineEdit(fingerprint)
            box.setReadOnly(True)
            body.addWidget(box)
            body.addWidget(button("Copy fingerprint", lambda: QApplication.clipboard().setText(fingerprint), "link"))

        def leave():
            dialog.accept()
            self.request("sign_out")

        body.addWidget(button("Sign out", leave))
        dialog.exec()

    def worker_finished(self):
        self.ready = False
        if self.closing:
            self.close()

    def closeEvent(self, event):
        if self.worker.isRunning():
            self.closing = True
            self.worker.stop()
            event.ignore()
        else:
            event.accept()


def main(argv=None):
    parser = argparse.ArgumentParser(description="SecureConnect Enterprise desktop")
    default_dir = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "SecureConnectEnterprise"
    parser.add_argument("--data-dir", type=Path, default=default_dir)
    parser.add_argument("--deployment", type=Path, default=Path("deployment.json"))
    parser.add_argument("--smoke-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    app = QApplication([sys.argv[0]])
    app.setApplicationName("SecureConnect Enterprise")
    app.setApplicationVersion(__version__)
    app.setWindowIcon(QIcon(mark()))
    app.setStyle("Fusion")
    try:
        deployment = Deployment.load(args.deployment)
        config_error = False
    except (KeyError, OSError, ValueError):
        deployment = Deployment.load("deployment.json") if not Path("deployment.json").is_file() else Deployment("", "", "")
        config_error = True
    settings = QSettings(str(args.data_dir / "settings.ini"), QSettings.Format.IniFormat)
    window = EnterpriseWindow(deployment, args.data_dir, settings, start_worker=not config_error)
    if config_error:
        window.show_message(window.login_error, "The workspace settings are invalid. Contact your administrator.")
    window.show()
    if args.smoke_test:
        QTimer.singleShot(450, window.close)
    return app.exec()
