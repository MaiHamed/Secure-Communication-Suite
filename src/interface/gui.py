import sys
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from src.services.message_service import (
    authenticate,
    create_account,
    get_inbox,
    get_sent,
    list_users,
    send_message,
)


STYLE = """
QWidget { background: #f4f6fa; color: #172033; font-family: 'Arial'; font-size: 14px; }
QFrame#card { background: white; border: 1px solid #e5e9f1; border-radius: 14px; }
QLabel#brand { color: #3458d4; font-size: 15px; font-weight: 700; }
QLabel#title { font-size: 25px; font-weight: 700; }
QLabel#muted { color: #778198; }
QLineEdit, QTextEdit, QComboBox { background: white; border: 1px solid #dce2ed; border-radius: 8px; padding: 10px; }
QLineEdit:focus, QTextEdit:focus, QComboBox:focus { border: 1px solid #5474ed; }
QPushButton { background: #3e5fe0; color: white; border: 0; border-radius: 8px; padding: 10px 16px; font-weight: 600; }
QPushButton:hover { background: #304fc7; }
QPushButton#subtle { color: #3e5fe0; background: transparent; padding: 4px; }
QListWidget { background: white; border: 0; outline: 0; }
QListWidget::item { padding: 12px 9px; border-bottom: 1px solid #eef0f5; }
QListWidget::item:selected { background: #edf1ff; color: #253eaa; }
"""


def named_label(text, name):
    label = QLabel(text)
    label.setObjectName(name)
    return label


class AuthWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Secure Communication Suite")
        self.setFixedSize(470, 570)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(44, 32, 44, 32)
        outer.addWidget(named_label("SECURE COMMUNICATION SUITE", "brand"))
        outer.addSpacing(35)
        self.heading = named_label("Welcome back", "title")
        outer.addWidget(self.heading)
        self.subheading = named_label("Sign in to your secure workspace", "muted")
        outer.addWidget(self.subheading)
        outer.addSpacing(24)
        self.username = QLineEdit()
        self.username.setPlaceholderText("Username")
        self.password = QLineEdit()
        self.password.setPlaceholderText("Password")
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        outer.addWidget(self.username)
        outer.addSpacing(12)
        outer.addWidget(self.password)
        outer.addSpacing(18)
        self.action = QPushButton("Sign in")
        self.action.clicked.connect(self.submit)
        outer.addWidget(self.action)
        self.toggle = QPushButton("Create an account")
        self.toggle.setObjectName("subtle")
        self.toggle.clicked.connect(self.toggle_mode)
        outer.addWidget(self.toggle, alignment=Qt.AlignmentFlag.AlignHCenter)
        outer.addStretch()
        outer.addWidget(named_label("Messages are encrypted for the recipient and signed by the sender.", "muted"))
        self.register_mode = False

    def toggle_mode(self):
        self.register_mode = not self.register_mode
        self.heading.setText("Create your account" if self.register_mode else "Welcome back")
        self.subheading.setText("Your secure identity keys will be created on this device" if self.register_mode else "Sign in to your secure workspace")
        self.action.setText("Create account" if self.register_mode else "Sign in")
        self.toggle.setText("I already have an account" if self.register_mode else "Create an account")

    def submit(self):
        username, password = self.username.text().strip(), self.password.text()
        try:
            if self.register_mode:
                create_account(username, password)
            identity = authenticate(username, password)
        except (ValueError, OSError) as error:
            QMessageBox.warning(self, "Could not sign in", str(error))
            return
        self.main_window = MailWindow(*identity)
        self.main_window.show()
        self.close()


class MailWindow(QMainWindow):
    def __init__(self, username, private_key):
        super().__init__()
        self.username = username
        self.private_key = private_key
        self.messages = []
        self.current_folder = "inbox"
        self.setWindowTitle("Secure Communication Suite")
        self.resize(1080, 720)
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(28, 22, 28, 24)
        header = QHBoxLayout()
        brand = named_label("SECURE COMMUNICATION SUITE", "brand")
        header.addWidget(brand)
        header.addStretch()
        header.addWidget(QLabel(f"Signed in as <b>{self.username}</b>"))
        logout = QPushButton("Sign out")
        logout.clicked.connect(self.sign_out)
        header.addWidget(logout)
        layout.addLayout(header)
        layout.addSpacing(20)
        layout.addWidget(named_label("Your messages", "title"))
        layout.addWidget(named_label("Private, encrypted communication on this device", "muted"))
        layout.addSpacing(16)

        columns = QHBoxLayout()
        nav = QFrame()
        nav.setObjectName("card")
        nav.setFixedWidth(225)
        nav_layout = QVBoxLayout(nav)
        nav_layout.setContentsMargins(16, 18, 16, 16)
        nav_layout.addWidget(named_label("MAILBOX", "muted"))
        self.inbox_button = QPushButton("Inbox")
        self.inbox_button.clicked.connect(lambda: self.load_folder("inbox"))
        self.sent_button = QPushButton("Sent")
        self.sent_button.clicked.connect(lambda: self.load_folder("sent"))
        nav_layout.addWidget(self.inbox_button)
        nav_layout.addWidget(self.sent_button)
        nav_layout.addSpacing(20)
        nav_layout.addWidget(named_label("NEW MESSAGE", "muted"))
        self.recipient = QComboBox()
        self.recipient.addItems(list_users(username))
        self.recipient.setPlaceholderText("Choose a recipient")
        nav_layout.addWidget(self.recipient)
        self.compose = QTextEdit()
        self.compose.setPlaceholderText("Write a message…")
        self.compose.setFixedHeight(145)
        nav_layout.addWidget(self.compose)
        self.send_button = QPushButton("Send encrypted message")
        self.send_button.clicked.connect(self.send)
        nav_layout.addWidget(self.send_button)
        nav_layout.addStretch()
        nav_layout.addWidget(named_label("AES-EAX encryption\nRSA key exchange\nRSA-PSS signature", "muted"))

        content = QFrame()
        content.setObjectName("card")
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(18, 18, 18, 18)
        self.folder_title = named_label("Inbox", "title")
        content_layout.addWidget(self.folder_title)
        self.message_list = QListWidget()
        self.message_list.currentRowChanged.connect(self.show_message)
        content_layout.addWidget(self.message_list, 1)
        self.preview = QTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setPlaceholderText("Select a message to read it.")
        self.preview.setMaximumHeight(180)
        content_layout.addWidget(self.preview)
        columns.addWidget(nav)
        columns.addWidget(content, 1)
        layout.addLayout(columns, 1)
        self.load_folder("inbox")

    def load_folder(self, folder):
        self.current_folder = folder
        self.folder_title.setText("Inbox" if folder == "inbox" else "Sent")
        self.messages = get_inbox(self.username, self.private_key) if folder == "inbox" else get_sent(self.username)
        self.message_list.clear()
        self.preview.clear()
        if not self.messages:
            self.message_list.addItem("No messages yet")
            return
        for message in reversed(self.messages):
            stamp = self.format_date(message.get("sent_at", ""))
            if folder == "inbox":
                verified = "  ·  verified" if message.get("verified") else "  ·  signature invalid"
                line = f"{message.get('sender', 'Unknown')}   ·   {stamp}{verified}"
            else:
                line = f"To: {message.get('recipient', 'Unknown')}   ·   {stamp}"
            self.message_list.addItem(line)

    @staticmethod
    def format_date(value):
        try:
            return datetime.fromisoformat(value).astimezone().strftime("%b %d, %H:%M")
        except (ValueError, TypeError):
            return ""

    def show_message(self, row):
        if row < 0 or row >= len(self.messages):
            return
        message = list(reversed(self.messages))[row]
        if self.current_folder == "inbox":
            status = "Signature verified" if message.get("verified") else "Signature could not be verified"
            self.preview.setPlainText(f"From: {message.get('sender')}\n{self.format_date(message.get('sent_at'))}\n{status}\n\n{message.get('body', '')}")
        else:
            self.preview.setPlainText(f"To: {message.get('recipient')}\n{self.format_date(message.get('sent_at'))}\nEncrypted message sent.")

    def send(self):
        recipient = self.recipient.currentText()
        try:
            send_message(self.username, self.private_key, recipient, self.compose.toPlainText())
        except (ValueError, OSError) as error:
            QMessageBox.warning(self, "Message not sent", str(error))
            return
        self.compose.clear()
        self.load_folder("sent")

    def sign_out(self):
        self.login_window = AuthWindow()
        self.login_window.show()
        self.close()


def run():
    app = QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    window = AuthWindow()
    window.show()
    return app.exec()
