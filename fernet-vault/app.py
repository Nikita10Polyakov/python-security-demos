"""
Practical work #1
Access control based on password authentication
Variant 10: password must contain Latin letters, Cyrillic characters and digits.

Author: Polyakov Mykyta, group KNm-25-1
"""

import os
import sys
import json
import base64
import re
import tkinter as tk
from tkinter import messagebox, scrolledtext

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

if getattr(sys, "frozen", False):
    # Running as a PyInstaller-built executable: __file__ would point to a
    # temporary extraction folder that gets deleted on exit, so config.json
    # and secret_data.enc must be anchored to the executable's own location.
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
DATA_FILE = os.path.join(BASE_DIR, "secret_data.enc")

# Default password satisfies variant 10: Cyrillic ("Доступ"), Latin letter ("A"), digit ("1").
DEFAULT_PASSWORD = "Доступ1A"

SAMPLE_TEXT = (
    "Це конфіденційні дані, доступ до яких захищено паролем.\n"
    "Файл зберігається на диску у зашифрованому вигляді (Fernet, AES-128 + HMAC).\n"
    "Розшифрування відбувається лише після успішної парольної аутентифікації.\n"
)

PBKDF2_ITERATIONS = 200_000
MAX_ATTEMPTS = 3
LOCK_SECONDS = 15


def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a Fernet key from the user's password and salt via PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def load_salt() -> bytes:
    """Loads the salt from the config file."""
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    return base64.b64decode(cfg["salt"])


def save_config(salt: bytes) -> None:
    cfg = {"salt": base64.b64encode(salt).decode("utf-8")}
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


def encrypt_and_save(content: str, password: str) -> None:
    """Encrypts content with a fresh key (new salt) and writes both the data and config files."""
    salt = os.urandom(16)
    key = derive_key(password, salt)
    token = Fernet(key).encrypt(content.encode("utf-8"))
    with open(DATA_FILE, "wb") as f:
        f.write(token)
    save_config(salt)


def decrypt_with_password(password: str) -> str:
    """
    Attempts to decrypt the data file with the given password.
    Returns the plaintext on success, otherwise raises InvalidToken.
    """
    salt = load_salt()
    key = derive_key(password, salt)
    with open(DATA_FILE, "rb") as f:
        token = f.read()
    plaintext = Fernet(key).decrypt(token)
    return plaintext.decode("utf-8")


def ensure_initialized() -> None:
    """On first run, creates the config and the protected data file using the default password."""
    if not os.path.exists(CONFIG_FILE) or not os.path.exists(DATA_FILE):
        encrypt_and_save(SAMPLE_TEXT, DEFAULT_PASSWORD)


LATIN_RE = re.compile(r"[A-Za-z]")
CYRILLIC_RE = re.compile(r"[А-Яа-яЁёІіЇїЄєҐґ]")
DIGIT_RE = re.compile(r"[0-9]")


def validate_password(password: str):
    """
    Checks the password against the variant 10 requirements.
    Returns (True, "") if valid, otherwise (False, message listing the failed requirements).
    """
    errors = []
    if not LATIN_RE.search(password):
        errors.append("повинна бути хоча б одна латинська буква (a-z, A-Z)")
    if not CYRILLIC_RE.search(password):
        errors.append("повинен бути хоча б один символ кирилиці (а-я, А-Я)")
    if not DIGIT_RE.search(password):
        errors.append("повинна бути хоча б одна цифра (0-9)")
    if not password:
        errors.append("пароль не може бути порожнім")

    if errors:
        message = "Пароль не відповідає вимогам:\n- " + "\n- ".join(errors)
        return False, message
    return True, ""


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Контроль доступу - парольна аутентифікація")
        self.geometry("560x420")
        self.resizable(False, False)

        self.current_password = None
        self._current_content: str | None = None  # decrypted file content held after login
        self.failed_attempts = 0
        self.locked = False

        ensure_initialized()
        self._build_login_frame()

    def _build_login_frame(self):
        self.login_frame = tk.Frame(self, padx=30, pady=30)
        self.login_frame.pack(fill="both", expand=True)

        tk.Label(
            self.login_frame,
            text="Вхід у систему",
            font=("Arial", 16, "bold"),
        ).pack(pady=(0, 20))

        tk.Label(self.login_frame, text="Введіть пароль:").pack(anchor="w")
        self.password_entry = tk.Entry(self.login_frame, show="*", width=40)
        self.password_entry.pack(pady=(5, 15))
        self.password_entry.bind("<Return>", lambda e: self.on_login())

        self.login_button = tk.Button(
            self.login_frame, text="Увійти", width=20, command=self.on_login
        )
        self.login_button.pack(pady=5)

        self.status_label = tk.Label(
            self.login_frame, text="", fg="red", wraplength=460, justify="left"
        )
        self.status_label.pack(pady=10)

        hint = (
            "Вимоги до пароля (варіант 10): наявність латинських букв,\n"
            "символів кирилиці і цифр."
        )
        tk.Label(self.login_frame, text=hint, fg="gray").pack(pady=(20, 0))

    def on_login(self):
        if self.locked:
            return

        password = self.password_entry.get()
        try:
            content = decrypt_with_password(password)
        except InvalidToken:
            self.failed_attempts += 1
            remaining = MAX_ATTEMPTS - self.failed_attempts
            if remaining > 0:
                self.status_label.config(
                    text=f"Невірний пароль. Залишилось спроб: {remaining}."
                )
            else:
                self._lock_login()
            return

        # login successful
        self.failed_attempts = 0
        self.current_password = password
        self.password_entry.delete(0, tk.END)
        self.status_label.config(text="")
        self._show_main_frame(content)

    def _lock_login(self):
        self.locked = True
        self.login_button.config(state="disabled")
        self.password_entry.config(state="disabled")
        self._lock_countdown(LOCK_SECONDS)

    def _lock_countdown(self, seconds_left: int):
        if seconds_left <= 0:
            self.locked = False
            self.failed_attempts = 0
            self.login_button.config(state="normal")
            self.password_entry.config(state="normal")
            self.status_label.config(text="")
            return

        self.status_label.config(
            text=f"Перевищено кількість спроб. Спробуйте через {seconds_left} с."
        )
        self.after(1000, lambda: self._lock_countdown(seconds_left - 1))

    def _show_main_frame(self, content: str):
        self.login_frame.destroy()

        self.main_frame = tk.Frame(self, padx=20, pady=20)
        self.main_frame.pack(fill="both", expand=True)

        tk.Label(
            self.main_frame,
            text="Вміст захищеного файлу",
            font=("Arial", 14, "bold"),
        ).pack(anchor="w")

        text_widget = scrolledtext.ScrolledText(
            self.main_frame, width=64, height=12, wrap="word"
        )
        text_widget.insert("1.0", content)
        text_widget.config(state="disabled")
        text_widget.pack(pady=10)

        button_row = tk.Frame(self.main_frame)
        button_row.pack(pady=10, fill="x")

        tk.Button(
            button_row, text="Змінити пароль", command=self.on_open_change_password
        ).pack(side="left")

        tk.Button(
            button_row, text="Вийти з системи", command=self.on_logout
        ).pack(side="right")

        self._current_content = content

    def on_logout(self):
        self.current_password = None
        self._current_content = None
        self.main_frame.destroy()
        self._build_login_frame()

    def on_open_change_password(self):
        dialog = tk.Toplevel(self)
        dialog.title("Зміна пароля")
        dialog.geometry("420x320")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        padded = tk.Frame(dialog, padx=20, pady=20)
        padded.pack(fill="both", expand=True)

        tk.Label(padded, text="Поточний пароль:").pack(anchor="w")
        old_entry = tk.Entry(padded, show="*", width=35)
        old_entry.pack(pady=(0, 10))

        tk.Label(padded, text="Новий пароль:").pack(anchor="w")
        new_entry = tk.Entry(padded, show="*", width=35)
        new_entry.pack(pady=(0, 10))

        tk.Label(padded, text="Підтвердження нового пароля:").pack(anchor="w")
        confirm_entry = tk.Entry(padded, show="*", width=35)
        confirm_entry.pack(pady=(0, 10))

        error_label = tk.Label(
            padded, text="", fg="red", wraplength=380, justify="left"
        )
        error_label.pack(pady=(5, 10))

        def on_save():
            old_pw = old_entry.get()
            new_pw = new_entry.get()
            confirm_pw = confirm_entry.get()

            if old_pw != self.current_password:
                error_label.config(text="Поточний пароль введено неправильно.")
                return

            if new_pw != confirm_pw:
                error_label.config(text="Новий пароль і підтвердження не співпадають.")
                return

            is_valid, message = validate_password(new_pw)
            if not is_valid:
                error_label.config(text=message)
                return

            if self._current_content is None:
                error_label.config(text="Внутрішня помилка: дані не завантажено. Увійдіть у систему повторно.")
                return

            encrypt_and_save(self._current_content, new_pw)
            self.current_password = new_pw
            messagebox.showinfo("Готово", "Пароль успішно змінено.")
            dialog.destroy()

        tk.Button(padded, text="Зберегти", width=20, command=on_save).pack(pady=10)


if __name__ == "__main__":
    app = App()
    app.mainloop()
