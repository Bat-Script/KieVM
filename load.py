import os
import sys
import base64
import hashlib
import json
import tempfile
import tkinter as tk

try:
    import pycdlib
except ImportError:
    sys.exit("pycdlib not installed!! Run: pip install pycdlib")

try:
    from tkinterweb import HtmlFrame
except ImportError:
    sys.exit("tkinterweb not installed!! Run: pip install tkinterweb")

ISO_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "os.iso")


#############################################
XOR_KEY = b"ISO_password123"                                      ## PWD
#############################################


def xd(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def rif(iso, search_paths):
    for kwargs in search_paths:
        try:
            tmp = tempfile.NamedTemporaryFile(delete=False)
            tmp.close()
            iso.get_file_from_iso(tmp.name, **kwargs)
            with open(tmp.name, "rb") as f:
                data = f.read()
            os.unlink(tmp.name)
            return data
        except Exception:
            try:
                os.unlink(tmp.name)
            except Exception:
                pass
    return None


def ear(iso_path: str) -> str:
    iso = pycdlib.PyCdlib()
    iso.open(iso_path)

    # Step 1: Read and decrypt manifest
    print("  Reading manifest...")
    manifest_raw = rif(iso, [
        {"joliet_path": "/data/meta/manifest.dat"},
        {"rr_path": "/data/meta/manifest.dat"},
        {"iso_path": "/DATA/META/MANIFEST.DAT;1"},
    ])
    if manifest_raw is None:
        iso.close()
        sys.exit("Error: manifest.dat not found in ISO.")
    manifest_decrypted = xd(base64.b64decode(manifest_raw), XOR_KEY)
    manifest = json.loads(manifest_decrypted.decode("utf-8"))
    print(f"  Manifest: {manifest['chunks']} chunks, {manifest['original_size']} bytes")
    print("  Verifying integrity...")
    checksum_raw = rif(iso, [
        {"joliet_path": "/data/core/verify.dat"},
        {"rr_path": "/data/core/verify.dat"},
        {"iso_path": "/DATA/CORE/VERIFY.DAT;1"},
    ])
    if checksum_raw is None:
        iso.close()
        sys.exit("Error: file (verify.dat) not found in ISO.")

    checksum_decrypted = xd(base64.b64decode(checksum_raw), XOR_KEY).decode("utf-8")
    expected_hash = checksum_decrypted.split("SHA256:")[1].split("\n")[0]

    # Step 3: Reassemble chunks in order
    print(f"  Reassembling {manifest['chunks']} segments...")
    assembled = bytearray()
    for idx in range(manifest["chunks"]):
        fname = f"{idx:04d}.seg"
        seg_raw = rif(iso, [
            {"joliet_path": f"/data/seg/{fname}"},
            {"rr_path": f"/data/seg/{fname}"},
            {"iso_path": f"/DATA/SEG/{fname.upper()};1"},
        ])
        if seg_raw is None:
            iso.close()
            sys.exit(f"Error: Segment {fname} missing from ISO.")

        decrypted_chunk = xd(base64.b64decode(seg_raw), XOR_KEY)
        assembled.extend(decrypted_chunk)

    iso.close()

    actual_hash = hashlib.sha256(bytes(assembled)).hexdigest()
    if actual_hash != expected_hash:
        sys.exit(f"INTEGRITY CHECK FAILED! :(\n  Expected: {expected_hash}\n  Got:      {actual_hash}")

    print(f"Integrity verified.")
    return assembled.decode("utf-8")


class ProtectedViewer:
    def __init__(self, root, html_content):
        self.root = root
        self.root.title("KieVM")


#############################################
        self.root.geometry("1024x768")
#############################################


        self.root.minsize(640, 480)
        self.root.configure(bg="#0a0a0a")

        self.html_frame = HtmlFrame(root, messages_enabled=False)
        self.html_frame.load_html(html_content)
        self.html_frame.pack(fill="both", expand=True)
        self.root.bind("<Escape>", lambda e: self.root.destroy())
def main():
    if not os.path.isfile(ISO_PATH):
        sys.exit(f"Error: {ISO_PATH} not found.\nRun convertor.py first.")

    print("Extracting and verifying ISO contents...")
    html = ear(ISO_PATH)
    print(f"Reassembled {len(html)} bytes. Launching viewer...")

    root = tk.Tk()
    ProtectedViewer(root, html)
    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except:
        print("\n\nWhoops! WE DUE A PROBLEM!!\n\tThis error is unknown sometimes! But we have suggestion:\n- Check out that are you entered ISO file password or not.")