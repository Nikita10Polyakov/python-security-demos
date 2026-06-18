import base64
import hashlib
import json
import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))

USERS_FILE   = os.path.join(BASE_DIR, "users.json")
DATA_FILE    = os.path.join(BASE_DIR, "data.txt")
LICENSE_FILE = os.path.join(BASE_DIR, "license_state.json")

# ECC public key (secp256r1) embedded for license verification.
PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4KXPIf/WJ2u9ebo4uy47+rjwmBU4
uNJYaMkoEN8on8+GbK3Nr0YDbanlcxyxaTBGPHo3aTnlFMFEpGRatY6WWQ==
-----END PUBLIC KEY-----"""

DEMO_CHAR_LIMIT = 80

SAMPLE_DATA = (
    "Це захищений документ, доступний лише авторизованим користувачам.\n\n"
    "Розділ 1. Вступ\n"
    "Програма демонструє модель розповсюдження Demoware: базовий функціонал\n"
    "доступний у демо-режимі, повний — після активації ліцензії.\n\n"
    "Розділ 2. Основний зміст\n"
    "У демо-версії цей текст обрізається. Після активації ліцензійного файлу\n"
    "відображається повністю, а також стають доступні додаткові функції:\n"
    "редагування документа та зміна пароля.\n\n"
    "Розділ 3. Висновок\n"
    "Ліцензійний файл підписано алгоритмом ECDSA (secp256r1).\n"
    "Перевірка підпису виконується вбудованим публічним ключем.\n"
)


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
    return load_users().get(username) == hash_password(password)


def user_exists(username: str) -> bool:
    return username in load_users()


def ensure_data_file() -> None:
    if not os.path.exists(DATA_FILE):
        with open(DATA_FILE, "w", encoding="utf-8") as f:
            f.write(SAMPLE_DATA)


def read_data() -> str:
    ensure_data_file()
    with open(DATA_FILE, "r", encoding="utf-8") as f:
        return f.read()


def write_data(content: str) -> None:
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        f.write(content)


def is_activated() -> bool:
    if not os.path.exists(LICENSE_FILE):
        return False
    with open(LICENSE_FILE, "r", encoding="utf-8") as f:
        return json.load(f).get("activated", False)


def save_activation(licensee: str) -> None:
    with open(LICENSE_FILE, "w", encoding="utf-8") as f:
        json.dump({"activated": True, "licensee": licensee}, f, indent=2)


def verify_license(path: str) -> tuple[bool, str]:
    """
    Loads a .lic JSON file and verifies its ECDSA signature against the embedded
    public key. Returns (True, licensee_name) on success, (False, error_msg) on failure.
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            lic = json.load(f)

        licensee = lic["licensee"]
        product  = lic["product"]
        issued   = lic["issued"]
        sig_b64  = lic["signature"]

        message   = f"{licensee}|{product}|{issued}".encode("utf-8")
        signature = base64.b64decode(sig_b64)

        public_key = serialization.load_pem_public_key(PUBLIC_KEY_PEM)
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False, "Публічний ключ має невірний тип."
        public_key.verify(signature, message, ec.ECDSA(hashes.SHA256()))

        return True, licensee
    except InvalidSignature:
        return False, "Підпис ліцензійного файлу недійсний."
    except (KeyError, ValueError, Exception) as e:
        return False, f"Помилка читання ліцензійного файлу: {e}"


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
            self.status.config(text="Невірний пароль.")
            return
        self.parent.open_main(username, password)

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
        self.status.config(fg="green", text="Реєстрацію виконано. Тепер увійдіть у систему.")


class MainScreen(tk.Frame):
    def __init__(self, parent: "App", username: str, password: str):
        super().__init__(parent, padx=20, pady=15)
        self.parent   = parent
        self.username = username
        self.password = password
        self.activated = is_activated()

        # Header
        header = tk.Frame(self)
        header.pack(fill="x", pady=(0, 8))
        tk.Label(header, text=f"Користувач: {username}", font=("Arial", 12, "bold")).pack(side="left")

        if self.activated:
            tk.Label(header, text="✔ Ліцензія активована",
                     fg="green", font=("Arial", 10)).pack(side="right")
        else:
            tk.Label(header, text="⚠ ДЕМО-ВЕРСІЯ",
                     fg="orange", font=("Arial", 10, "bold")).pack(side="right")

        # Content area
        content = read_data()
        display = content if self.activated else content[:DEMO_CHAR_LIMIT] + "...\n\n[Повний текст доступний після активації ліцензії]"

        self.text = scrolledtext.ScrolledText(self, width=62, height=10, wrap="word")
        self.text.insert("1.0", display)
        self.text.config(state="normal" if self.activated else "disabled")
        self.text.pack(pady=(0, 10))

        # Buttons
        btn_row = tk.Frame(self)
        btn_row.pack(fill="x")

        if self.activated:
            tk.Button(btn_row, text="Зберегти зміни",  width=18, command=self._save).pack(side="left", padx=4)
            tk.Button(btn_row, text="Змінити пароль",  width=18, command=self._change_password).pack(side="left", padx=4)
        else:
            tk.Button(btn_row, text="Активувати ліцензію", width=22, command=self._activate).pack(side="left", padx=4)

        tk.Button(btn_row, text="Вийти", width=10, command=self._logout).pack(side="right", padx=4)

        if not self.activated:
            tk.Label(self, text="Демо-версія: перегляд обмежено, редагування та зміна пароля недоступні.",
                     fg="gray", wraplength=500, font=("Arial", 9)).pack(pady=(6, 0))

    def _save(self):
        content = self.text.get("1.0", tk.END).rstrip("\n")
        write_data(content)
        messagebox.showinfo("Збережено", "Документ збережено.")

    def _change_password(self):
        dialog = tk.Toplevel(self.parent)
        dialog.title("Зміна пароля")
        dialog.geometry("360x200")
        dialog.resizable(False, False)
        dialog.transient(self.parent)
        dialog.grab_set()

        padded = tk.Frame(dialog, padx=20, pady=15)
        padded.pack(fill="both", expand=True)

        tk.Label(padded, text="Новий пароль:").pack(anchor="w")
        new_entry = tk.Entry(padded, show="*", width=32)
        new_entry.pack(pady=(3, 8))

        tk.Label(padded, text="Підтвердження:").pack(anchor="w")
        confirm_entry = tk.Entry(padded, show="*", width=32)
        confirm_entry.pack(pady=(3, 10))

        err = tk.Label(padded, text="", fg="red")
        err.pack()

        def on_save():
            new_pw = new_entry.get()
            if new_pw != confirm_entry.get():
                err.config(text="Паролі не співпадають.")
                return
            if not new_pw:
                err.config(text="Пароль не може бути порожнім.")
                return
            users = load_users()
            users[self.username] = hash_password(new_pw)
            save_users(users)
            self.password = new_pw
            messagebox.showinfo("Готово", "Пароль змінено.")
            dialog.destroy()

        tk.Button(padded, text="Зберегти", width=16, command=on_save).pack()

    def _activate(self):
        path = filedialog.askopenfilename(
            title="Оберіть файл ліцензії",
            filetypes=[("License file", "*.lic"), ("All files", "*.*")],
        )
        if not path:
            return
        ok, result = verify_license(path)
        if ok:
            save_activation(result)
            messagebox.showinfo("Активовано", f"Ліцензію активовано.\nЛіцензіат: {result}")
            self.parent.open_main(self.username, self.password)
        else:
            messagebox.showerror("Помилка активації", result)

    def _logout(self):
        self.parent.open_auth()


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SecureViewer")
        self.geometry("560x380")
        self.resizable(False, False)
        self._current_frame: tk.Frame | None = None
        ensure_data_file()
        self.open_auth()

    def _switch(self, frame: tk.Frame) -> None:
        if self._current_frame:
            self._current_frame.destroy()
        self._current_frame = frame
        frame.pack(fill="both", expand=True)

    def open_auth(self) -> None:
        self._switch(AuthScreen(self))

    def open_main(self, username: str, password: str) -> None:
        self._switch(MainScreen(self, username, password))


if __name__ == "__main__":
    app = App()
    app.mainloop()
