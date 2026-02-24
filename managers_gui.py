import os
import json
import base64
import secrets
import string
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet, InvalidToken

VAULT_FILE = "vault.dat"

# ================= ENCRYPTION =================

def generate_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def encrypt_data(data, password, salt):
    key = generate_key(password, salt)
    fernet = Fernet(key)
    return fernet.encrypt(json.dumps(data).encode())

def decrypt_data(encrypted_data, password, salt):
    key = generate_key(password, salt)
    fernet = Fernet(key)
    return json.loads(fernet.decrypt(encrypted_data).decode())

# ================= PASSWORD GENERATOR =================

def generate_password(length=12):
    chars = string.ascii_letters + string.digits + string.punctuation
    return ''.join(secrets.choice(chars) for _ in range(length))

# ================= GUI APPLICATION =================

class PasswordManager(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("Secure Password Manager")
        self.geometry("800x600")
        self.configure(bg="#EDE7F6")
        self.resizable(False, False)

        self.master_password = None
        self.salt = None
        self.data = {}

        self.show_start_screen()

    # ---------- START SCREEN ----------
    def show_start_screen(self):
        self.clear()

        tk.Label(self, text="Password Manager",
                 font=("Helvetica", 26, "bold"),
                 bg="#EDE7F6", fg="#5E35B1").pack(pady=40)

        if not os.path.exists(VAULT_FILE):
            tk.Button(self, text="Create Master Password",
                      font=("Helvetica", 14),
                      bg="#7E57C2", fg="white",
                      width=25, height=2,
                      command=self.create_master_password).pack(pady=20)
        else:
            tk.Button(self, text="Login",
                      font=("Helvetica", 14),
                      bg="#7E57C2", fg="white",
                      width=25, height=2,
                      command=self.login_screen).pack(pady=20)

    # ---------- CREATE MASTER PASSWORD ----------
    def create_master_password(self):
        password = simpledialog.askstring("Create Master Password",
                                          "Enter Master Password:",
                                          show="*")
        if not password:
            return

        confirm = simpledialog.askstring("Confirm Password",
                                         "Confirm Master Password:",
                                         show="*")
        if password != confirm:
            messagebox.showerror("Error", "Passwords do not match!")
            return

        self.salt = secrets.token_bytes(16)
        self.data = {}
        encrypted = encrypt_data(self.data, password, self.salt)

        with open(VAULT_FILE, "wb") as f:
            f.write(self.salt + encrypted)

        messagebox.showinfo("Success", "Master Password Created Successfully!")
        self.master_password = password
        self.show_main_screen()

    # ---------- LOGIN ----------
    def login_screen(self):
        password = simpledialog.askstring("Login",
                                          "Enter Master Password:",
                                          show="*")
        if not password:
            return

        try:
            with open(VAULT_FILE, "rb") as f:
                file_data = f.read()

            self.salt = file_data[:16]
            encrypted_data = file_data[16:]

            self.data = decrypt_data(encrypted_data, password, self.salt)
            self.master_password = password
            self.show_main_screen()

        except InvalidToken:
            messagebox.showerror("Error", "Wrong Master Password!")

    # ---------- MAIN SCREEN ----------
    def show_main_screen(self):
        self.clear()

        tk.Label(self, text="Secure Password Vault",
                 font=("Helvetica", 20, "bold"),
                 bg="#EDE7F6", fg="#311B92").pack(pady=20)

        button_frame = tk.Frame(self, bg="#EDE7F6")
        button_frame.pack(pady=10)

        buttons = [
            ("Add Entry", self.add_entry),
            ("View All", self.view_all),
            ("Search Entry", self.search_entry),
            ("Delete Entry", self.delete_entry),
            ("Generate Password", self.generate_password_popup),
            ("Exit", self.destroy)
        ]

        row = 0
        col = 0
        for text, cmd in buttons:
            tk.Button(button_frame, text=text,
                      bg="#7E57C2", fg="white",
                      width=18, height=2,
                      font=("Helvetica", 12),
                      command=cmd).grid(row=row, column=col, padx=10, pady=10)
            col += 1
            if col > 1:
                col = 0
                row += 1

        self.tree = ttk.Treeview(self,
                                 columns=("Site", "Username", "Password"),
                                 show="headings")
        self.tree.heading("Site", text="Site")
        self.tree.heading("Username", text="Username")
        self.tree.heading("Password", text="Password")
        self.tree.pack(pady=20, fill="x")

    # ---------- FEATURES ----------
    def add_entry(self):
        site = simpledialog.askstring("Add Entry", "Website:")
        if not site:
            return
        username = simpledialog.askstring("Add Entry", "Username:")
        if not username:
            return
        password = simpledialog.askstring("Add Entry",
                                          "Password (leave blank to auto-generate):",
                                          show="*")
        if not password:
            password = generate_password()
            messagebox.showinfo("Generated Password", password)

        self.data[site] = {"username": username, "password": password}
        encrypted = encrypt_data(self.data,
                                 self.master_password,
                                 self.salt)

        with open(VAULT_FILE, "wb") as f:
            f.write(self.salt + encrypted)

        messagebox.showinfo("Success", "Entry Added!")

    def view_all(self):
        self.tree.delete(*self.tree.get_children())
        for site, info in self.data.items():
            self.tree.insert("", "end",
                             values=(site,
                                     info["username"],
                                     info["password"]))

    def search_entry(self):
        site = simpledialog.askstring("Search", "Enter website:")
        if not site:
            return

        self.tree.delete(*self.tree.get_children())

        if site in self.data:
            info = self.data[site]
            self.tree.insert("", "end",
                             values=(site,
                                     info["username"],
                                     info["password"]))
        else:
            messagebox.showinfo("Not Found", "Entry not found!")

    def delete_entry(self):
        site = simpledialog.askstring("Delete", "Enter website:")
        if not site:
            return

        if site in self.data:
            del self.data[site]
            encrypted = encrypt_data(self.data,
                                     self.master_password,
                                     self.salt)
            with open(VAULT_FILE, "wb") as f:
                f.write(self.salt + encrypted)
            messagebox.showinfo("Deleted", "Entry Deleted!")
        else:
            messagebox.showerror("Error", "Entry not found!")

    def generate_password_popup(self):
        length = simpledialog.askinteger("Password Length",
                                         "Enter length (6-64):",
                                         minvalue=6, maxvalue=64)
        if not length:
            length = 12
        password = generate_password(length)
        messagebox.showinfo("Generated Password", password)

    def clear(self):
        for widget in self.winfo_children():
            widget.destroy()


if __name__ == "__main__":
    app = PasswordManager()
    app.mainloop()
