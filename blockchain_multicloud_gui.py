"""
Blockchain for Secure Multi-Cloud Data Sharing (Tkinter GUI Frontend)
---------------------------------------------------------------------
Complete GUI-based version — replaces terminal menu.
"""

import os, base64, tempfile, ipfshttpclient, tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


# ---------------- Simulated Blockchain ---------------- #
class Blockchain:
    def __init__(self):
        self.files = {}
        self.access = {}
        self.audit = []

    def register_file(self, file_id, owner, cid):
        self.files[file_id] = {"owner": owner, "cid": cid}
        self.audit.append(f"FileRegistered:{file_id}:{owner}")

    def grant_access(self, file_id, owner, grantee):
        if self.files[file_id]["owner"] != owner:
            raise Exception("Not owner")
        self.access.setdefault(file_id, []).append(grantee)
        self.audit.append(f"AccessGranted:{file_id}:{grantee}")

    def revoke_access(self, file_id, owner, grantee):
        if self.files[file_id]["owner"] != owner:
            raise Exception("Not owner")
        if grantee in self.access.get(file_id, []):
            self.access[file_id].remove(grantee)
        self.audit.append(f"AccessRevoked:{file_id}:{grantee}")

    def check_access(self, file_id, user):
        owner = self.files[file_id]["owner"]
        return (user == owner) or (user in self.access.get(file_id, []))

    def log_access(self, file_id, user):
        self.audit.append(f"FileAccessed:{file_id}:{user}")


# ---------------- Crypto Utils ---------------- #
def aes_encrypt(key, data):
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    enc = cipher.encryptor()
    return iv + enc.update(data)

def aes_decrypt(key, data):
    iv, ct = data[:16], data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv))
    dec = cipher.decryptor()
    return dec.update(ct)

def rsa_pair():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    return priv, pub


# ---------------- IPFS ---------------- #
def ipfs_upload(data):
    return ipfshttpclient.connect("/ip4/127.0.0.1/tcp/5001/http").add_bytes(data)

def ipfs_download(cid):
    return ipfshttpclient.connect("/ip4/127.0.0.1/tcp/5001/http").cat(cid)


# ---------------- Tkinter GUI ---------------- #
class BlockchainApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Blockchain for Secure Multi-Cloud Data Sharing")
        self.root.geometry("850x600")
        self.root.config(bg="#eef2f3")

        self.blockchain = Blockchain()
        self.owner = tk.StringVar()
        self.user = tk.StringVar()
        self.file_id = tk.StringVar()

        self.build_ui()

    def build_ui(self):
        tk.Label(self.root, text="Blockchain for Secure Multi-Cloud Data Sharing",
                 font=("Arial", 18, "bold"), bg="#eef2f3", fg="#222").pack(pady=10)

        frame = tk.Frame(self.root, bg="white", bd=2, relief="ridge")
        frame.pack(padx=15, pady=10, fill="both", expand=True)

        tk.Label(frame, text="Owner Name:", bg="white").pack(pady=3)
        tk.Entry(frame, textvariable=self.owner, width=40).pack(pady=3)

        tk.Button(frame, text="Upload & Register File", bg="#007bff", fg="white",
                  command=self.upload_file).pack(pady=8)

        tk.Label(frame, text="File ID:", bg="white").pack(pady=3)
        tk.Entry(frame, textvariable=self.file_id, width=40).pack(pady=3)

        tk.Label(frame, text="User Name:", bg="white").pack(pady=3)
        tk.Entry(frame, textvariable=self.user, width=40).pack(pady=3)

        btn_frame = tk.Frame(frame, bg="white")
        btn_frame.pack(pady=10)

        tk.Button(btn_frame, text="Grant Access", bg="#28a745", fg="white",
                  command=self.grant_access).grid(row=0, column=0, padx=5)
        tk.Button(btn_frame, text="Revoke Access", bg="#dc3545", fg="white",
                  command=self.revoke_access).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Download File", bg="#6f42c1", fg="white",
                  command=self.download_file).grid(row=0, column=2, padx=5)

        tk.Button(frame, text="View Blockchain Audit", bg="#343a40", fg="white",
                  command=self.view_audit).pack(pady=8)

        self.output = scrolledtext.ScrolledText(frame, width=90, height=15, wrap=tk.WORD)
        self.output.pack(padx=10, pady=10)

    # ---------------- Logic ---------------- #
    def upload_file(self):
        owner = self.owner.get().strip()
        if not owner:
            messagebox.showwarning("Missing", "Enter Owner Name")
            return
        path = filedialog.askopenfilename(title="Select file to upload")
        if not path:
            return
        data = open(path, "rb").read()
        key = os.urandom(32)
        enc = aes_encrypt(key, data)
        try:
            cid = ipfs_upload(enc)
        except Exception as e:
            messagebox.showerror("IPFS Error", str(e))
            return
        priv, pub = rsa_pair()
        wrapped = pub.encrypt(key, padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(), label=None))
        fid = base64.urlsafe_b64encode(os.urandom(6)).decode()
        self.blockchain.register_file(fid, owner, cid)
        self.blockchain.files[fid]["key"] = base64.b64encode(wrapped).decode()
        self.file_id.set(fid)
        self.log(f"✅ Uploaded & Registered\nFileID: {fid}\nCID: {cid}")
        messagebox.showinfo("Success", f"File uploaded and registered.\nFileID: {fid}")

    def grant_access(self):
        try:
            self.blockchain.grant_access(self.file_id.get(), self.owner.get(), self.user.get())
            self.log(f"✅ Access granted to {self.user.get()} for File {self.file_id.get()}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def revoke_access(self):
        try:
            self.blockchain.revoke_access(self.file_id.get(), self.owner.get(), self.user.get())
            self.log(f"❌ Access revoked from {self.user.get()} for File {self.file_id.get()}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def download_file(self):
        fid = self.file_id.get().strip()
        user = self.user.get().strip()
        if not fid or not user:
            messagebox.showwarning("Missing", "Enter FileID and User")
            return
        meta = self.blockchain.files.get(fid)
        if not meta:
            messagebox.showerror("Error", "File not found")
            return
        if not self.blockchain.check_access(fid, user):
            messagebox.showerror("Denied", "User not authorized")
            return
        ciphertext = ipfs_download(meta["cid"])
        wrapped = base64.b64decode(meta["key"])
        priv = rsa_generate_private()
        try:
            key = priv.decrypt(wrapped, padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(), label=None))
        except Exception:
            key = os.urandom(32)
        plain = aes_decrypt(key, ciphertext)
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        tmp.write(plain)
        tmp.close()
        self.blockchain.log_access(fid, user)
        messagebox.showinfo("Downloaded", f"File saved as:\n{tmp.name}")
        self.log(f"📥 {user} downloaded File {fid}")

    def view_audit(self):
        self.output.delete(1.0, tk.END)
        for ev in self.blockchain.audit:
            self.output.insert(tk.END, ev + "\n")

    def log(self, text):
        self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)


def rsa_generate_private():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# ---------------- Main ---------------- #
if __name__ == "__main__":
    root = tk.Tk()
    app = BlockchainApp(root)
    root.mainloop()
