import base64
import binascii
import tkinter as tk
from tkinter import messagebox, ttk

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

NONCE_SIZE = 12
TAG_SIZE = 16
VALID_KEY_BYTES = (16, 24, 32)


def generate_key(bits: int = 256) -> str:

    return get_random_bytes(bits // 8).hex()


def parse_key(key_hex: str) -> bytes:

    key_hex = key_hex.strip().replace(" ", "")
    try:
        key = bytes.fromhex(key_hex)
    except ValueError:
        raise ValueError("Key must be hexadecimal (characters 0-9, a-f).")
    if len(key) not in VALID_KEY_BYTES:
        raise ValueError(
            f"Key is {len(key) * 8} bits. It must be 128, 192 or 256 bits "
            "(32, 48 or 64 hex characters)."
        )
    return key


def encrypt(plaintext: str, key: bytes) -> str:

    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return base64.b64encode(nonce + tag + ciphertext).decode("ascii")


def decrypt(token: str, key: bytes) -> str:

    try:
        raw = base64.b64decode(token.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Ciphertext is not valid Base64.")
    if len(raw) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Ciphertext is too short to be valid.")

    nonce = raw[:NONCE_SIZE]
    tag = raw[NONCE_SIZE:NONCE_SIZE + TAG_SIZE]
    ciphertext = raw[NONCE_SIZE + TAG_SIZE:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    try:
        plain = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise ValueError("Decryption failed: wrong key or corrupted data.")
    return plain.decode("utf-8")


class AESApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AES Encryption / Decryption")
        self.geometry("680x640")
        self.minsize(560, 560)
        self._build_ui()

    def _build_ui(self):
        pad = {"padx": 10, "pady": 4}
        frm = ttk.Frame(self, padding=10)
        frm.pack(fill="both", expand=True)
        frm.columnconfigure(0, weight=1)

        # Key section
        ttk.Label(frm, text="Secret key (hex, 128/192/256-bit)").grid(
            row=0, column=0, sticky="w", **pad)
        self.key_var = tk.StringVar()
        key_row = ttk.Frame(frm)
        key_row.grid(row=1, column=0, sticky="ew", **pad)
        key_row.columnconfigure(0, weight=1)
        self.key_entry = ttk.Entry(key_row, textvariable=self.key_var)
        self.key_entry.grid(row=0, column=0, sticky="ew")

        self.bits_var = tk.IntVar(value=256)
        ttk.Combobox(key_row, textvariable=self.bits_var, width=5,
                     values=(128, 192, 256), state="readonly"
                     ).grid(row=0, column=1, padx=4)
        ttk.Button(key_row, text="Generate random key",
                   command=self.on_generate).grid(row=0, column=2)

        self.key_info = ttk.Label(frm, text="Key length: 0 bits")
        self.key_info.grid(row=2, column=0, sticky="w", padx=10)
        self.key_var.trace_add("write", self._update_key_info)

        # Plaintext
        ttk.Label(frm, text="Plaintext message").grid(
            row=3, column=0, sticky="w", **pad)
        self.plain_box = tk.Text(frm, height=6, wrap="word")
        self.plain_box.grid(row=4, column=0, sticky="nsew", **pad)

        ttk.Button(frm, text="Encrypt  ↓", command=self.on_encrypt).grid(
            row=5, column=0, **pad)

        # Ciphertext
        ttk.Label(frm, text="Ciphertext (Base64: nonce + tag + data)").grid(
            row=6, column=0, sticky="w", **pad)
        self.cipher_box = tk.Text(frm, height=6, wrap="word")
        self.cipher_box.grid(row=7, column=0, sticky="nsew", **pad)

        ttk.Button(frm, text="Decrypt  ↓", command=self.on_decrypt).grid(
            row=8, column=0, **pad)

        # Decrypted output
        ttk.Label(frm, text="Decrypted message").grid(
            row=9, column=0, sticky="w", **pad)
        self.result_box = tk.Text(frm, height=6, wrap="word", state="disabled")
        self.result_box.grid(row=10, column=0, sticky="nsew", **pad)

        ttk.Button(frm, text="Clear all", command=self.on_clear).grid(
            row=11, column=0, **pad)

        for r in (4, 7, 10):
            frm.rowconfigure(r, weight=1)

    def _update_key_info(self, *_):
        text = self.key_var.get().strip().replace(" ", "")
        self.key_info.config(text=f"Key length: {len(text) * 4} bits")

    def _get_key(self):
        try:
            return parse_key(self.key_var.get())
        except ValueError as e:
            messagebox.showerror("Invalid key", str(e))
            return None

    def _set_result(self, text):
        self.result_box.config(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", text)
        self.result_box.config(state="disabled")

    # button handlers
    def on_generate(self):
        self.key_var.set(generate_key(self.bits_var.get()))

    def on_encrypt(self):
        key = self._get_key()
        if key is None:
            return
        message = self.plain_box.get("1.0", "end-1c")
        if not message:
            messagebox.showwarning("No input", "Enter a plaintext message.")
            return
        self.cipher_box.delete("1.0", "end")
        self.cipher_box.insert("1.0", encrypt(message, key))
        self._set_result("")

    def on_decrypt(self):
        key = self._get_key()
        if key is None:
            return
        token = self.cipher_box.get("1.0", "end-1c")
        if not token.strip():
            messagebox.showwarning("No input", "There is no ciphertext to decrypt.")
            return
        try:
            self._set_result(decrypt(token, key))
        except ValueError as e:
            self._set_result("")
            messagebox.showerror("Decryption error", str(e))

    def on_clear(self):
        self.key_var.set("")
        self.plain_box.delete("1.0", "end")
        self.cipher_box.delete("1.0", "end")
        self._set_result("")


def apply_style(app):
    background = "#eef3fa"
    blue = "#1f4e8c"

    app.configure(bg=background)
    style = ttk.Style(app)
    style.theme_use("clam")
    style.configure("TFrame", background=background)
    style.configure("TLabel", background=background,
                    foreground="#1b2a41", font=("Arial", 10, "bold"))
    style.configure("TButton", background=blue, foreground="white",
                    font=("Arial", 10, "bold"), padding=6)
    style.map("TButton", background=[("active", "#163a69")])
    style.configure("TEntry", padding=5)

    for box in (app.plain_box, app.cipher_box, app.result_box):
        box.configure(font=("Courier New", 10), relief="solid",
                      borderwidth=1, padx=8, pady=6)


if __name__ == "__main__":
    app = AESApp()
    apply_style(app)
    app.mainloop()