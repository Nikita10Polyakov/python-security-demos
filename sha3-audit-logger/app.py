import hashlib
import json
import os
import sys
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, scrolledtext

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

USERS_FILE = os.path.join(BASE_DIR, "users.json")
LOGS_DIR   = os.path.join(BASE_DIR, "logs")

# Re-authentication interval in milliseconds (3 minutes = 180 000 ms).
REAUTH_INTERVAL_MS = 3 * 60 * 1000
MAX_ATTEMPTS = 3


def hash_password(password: str) -> str:
    return hashlib.sha3_256(password.encode("utf-8")).hexdigest()


def load_users() -> dict:
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_users(users: dict) -> None:
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(users, f, ensure_ascii=False, indent=2)


def register_user(username: str, password: str) -> tuple[bool, str]:
    users = load_users()
    if username in users:
        return False, "Користувач з таким іменем вже існує."
    users[username] = hash_password(password)
    save_users(users)
    return True, ""


def verify_user(username: str, password: str) -> bool:
    users = load_users()
    return users.get(username) == hash_password(password)


def delete_user(username: str) -> None:
    users = load_users()
    users.pop(username, None)
    save_users(users)


def user_exists(username: str) -> bool:
    return username in load_users()


os.makedirs(LOGS_DIR, exist_ok=True)


def log_event(username: str, event: str) -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{timestamp} - [{username}]: {event}\n"
    log_path = os.path.join(LOGS_DIR, f"{username}.log")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line)


def read_log(username: str) -> str:
    log_path = os.path.join(LOGS_DIR, f"{username}.log")
    if not os.path.exists(log_path):
        return "(журнал порожній)"
    with open(log_path, "r", encoding="utf-8") as f:
        return f.read()


class ReauthDialog(tk.Toplevel):
    def __init__(self, parent: "App"):
        super().__init__(parent)
        self.parent = parent
        self.attempts = 0

        self.title("Повторна автентифікація")
        self.geometry("360x220")
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", lambda: None)  # forbid closing via X
        self.grab_set()
        self.transient(parent)

        tk.Label(
            self,
            text="Сесія заблокована.\nВведіть пароль для продовження роботи.",
            justify="center",
            wraplength=320,
        ).pack(pady=(20, 10))

        self.entry = tk.Entry(self, show="*", width=30)
        self.entry.pack(pady=5)
        self.entry.bind("<Return>", lambda e: self._on_confirm())

        self.status = tk.Label(self, text="", fg="red")
        self.status.pack(pady=5)

        tk.Button(self, text="Підтвердити", width=18, command=self._on_confirm).pack(pady=8)
        self.entry.focus_set()

    def _on_confirm(self):
        username = self.parent.username
        if username is None:
            return

        password = self.entry.get()
        self.entry.delete(0, tk.END)

        if verify_user(username, password):
            log_event(username, "повторна автентифікація пройдена успішно")
            self.grab_release()
            self.destroy()
            self.parent.schedule_reauth()
        else:
            self.attempts += 1
            remaining = MAX_ATTEMPTS - self.attempts
            log_event(
                username,
                f"невдала спроба повторної автентифікації ({self.attempts}/{MAX_ATTEMPTS})",
            )
            if remaining > 0:
                self.status.config(text=f"Невірний пароль. Залишилось спроб: {remaining}.")
            else:
                log_event(
                    username,
                    "обліковий запис видалено через перевищення кількості спроб повторної автентифікації",
                )
                delete_user(username)
                messagebox.showerror(
                    "Доступ заблоковано",
                    "Перевищено кількість спроб. Обліковий запис видалено.",
                )
                self.parent.destroy()


class AuthScreen(tk.Frame):
    def __init__(self, parent: "App"):
        super().__init__(parent, padx=30, pady=20)
        self.parent = parent

        tk.Label(self, text="Вхід у систему", font=("Arial", 15, "bold")).pack(pady=(0, 15))

        tk.Label(self, text="Ім'я користувача:").pack(anchor="w")
        self.username_entry = tk.Entry(self, width=35)
        self.username_entry.pack(pady=(3, 10))

        tk.Label(self, text="Пароль:").pack(anchor="w")
        self.password_entry = tk.Entry(self, show="*", width=35)
        self.password_entry.pack(pady=(3, 12))
        self.password_entry.bind("<Return>", lambda e: self._on_login())

        btn_row = tk.Frame(self)
        btn_row.pack()
        tk.Button(btn_row, text="Увійти",          width=14, command=self._on_login).pack(side="left", padx=5)
        tk.Button(btn_row, text="Зареєструватись", width=16, command=self._on_register).pack(side="left", padx=5)

        self.status = tk.Label(self, text="", fg="red", wraplength=380)
        self.status.pack(pady=8)

    def _on_login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        if not username or not password:
            self.status.config(text="Заповніть усі поля.")
            return
        if not user_exists(username):
            self.status.config(text="Користувача не знайдено.")
            return
        if not verify_user(username, password):
            log_event(username, "невдала спроба входу")
            self.status.config(text="Невірний пароль.")
            return

        log_event(username, "вхід у систему")
        self.parent.open_main(username)

    def _on_register(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get()

        if not username or not password:
            self.status.config(text="Заповніть усі поля.")
            return

        ok, msg = register_user(username, password)
        if not ok:
            self.status.config(text=msg)
            return

        log_event(username, "реєстрація нового облікового запису")
        self.status.config(fg="green", text="Реєстрацію виконано. Тепер увійдіть у систему.")


class MainScreen(tk.Frame):
    def __init__(self, parent: "App", username: str):
        super().__init__(parent, padx=25, pady=20)
        self.parent   = parent
        self.username = username

        tk.Label(self, text=f"Користувач: {username}", font=("Arial", 13, "bold")).pack(anchor="w", pady=(0, 15))

        tk.Button(self, text="Переглянути журнал дій",                    width=36, command=self._show_log).pack(pady=4)
        tk.Button(self, text="Показати останні 10 символів хешу пароля",  width=36, command=self._show_hash_tail).pack(pady=4)
        tk.Button(self, text="Вийти з системи",                           width=36, command=self._logout).pack(pady=4)

        self.info = tk.Label(self, text="", fg="navy", wraplength=460, justify="left")
        self.info.pack(pady=10)

    def _show_log(self):
        log_event(self.username, "перегляд журналу дій")
        content = read_log(self.username)

        win = tk.Toplevel(self.parent)
        win.title(f"Журнал дій — {self.username}")
        win.geometry("560x340")
        txt = scrolledtext.ScrolledText(win, wrap="word")
        txt.insert("1.0", content)
        txt.config(state="disabled")
        txt.pack(fill="both", expand=True, padx=10, pady=10)

    def _show_hash_tail(self):
        h    = load_users().get(self.username, "")
        tail = h[-10:] if len(h) >= 10 else h
        log_event(self.username, "перегляд останніх 10 символів хешу пароля")
        self.info.config(text=f"Останні 10 символів хешу (SHA-3): ...{tail}")

    def _logout(self):
        log_event(self.username, "вихід з системи")
        self.parent.open_auth()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Система контролю доступу")
        self.geometry("520x300")
        self.resizable(False, False)

        self.username: str | None = None
        self._reauth_job = None
        self._current_frame: tk.Frame | None = None

        self.open_auth()

    def _switch(self, frame: tk.Frame) -> None:
        if self._current_frame:
            self._current_frame.destroy()
        self._current_frame = frame
        frame.pack(fill="both", expand=True)

    def open_auth(self) -> None:
        self._cancel_reauth()
        self.username = None
        self._switch(AuthScreen(self))

    def open_main(self, username: str) -> None:
        self.username = username
        self._switch(MainScreen(self, username))
        self.schedule_reauth()

    def schedule_reauth(self) -> None:
        self._cancel_reauth()
        self._reauth_job = self.after(REAUTH_INTERVAL_MS, self._trigger_reauth)

    def _cancel_reauth(self) -> None:
        if self._reauth_job is not None:
            self.after_cancel(self._reauth_job)
            self._reauth_job = None

    def _trigger_reauth(self) -> None:
        if self.username:
            log_event(self.username, "запит повторної автентифікації (таймаут сесії)")
            ReauthDialog(self)


if __name__ == "__main__":
    app = App()
    app.mainloop()
