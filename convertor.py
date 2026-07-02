import os
import sys
import base64
import hashlib
import json
import pycdlib


#############################################
SOURCE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_ISO = os.path.join(SOURCE_DIR, "os.iso")
XOR_KEY = b"ISO_password123"
CHUNK_SIZE = 512
#############################################


def xe(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def cd(iso, parts):
    iso_acc = ""
    j_acc = ""
    for iso_p, rr_p, j_p in parts:
        iso_acc += "/" + iso_p
        j_acc += "/" + j_p
        try:
            iso.add_directory(iso_acc, rr_name=rr_p, joliet_path=j_acc)
        except Exception as e:
            if "already exists" not in str(e).lower():
                print(f"Warning creating dir {iso_acc}: {e}")
def afs(iso, local_path, dir_parts, filename_iso, filename_rr, filename_joliet):
    if dir_parts:
        cd(iso, dir_parts)

    parent_iso = "".join("/" + p[0] for p in dir_parts)
    parent_j = "".join("/" + p[2] for p in dir_parts)

    iso_path = f"{parent_iso}/{filename_iso};1"
    joliet_path = f"{parent_j}/{filename_joliet}"

    iso.add_file(local_path, iso_path, rr_name=filename_rr, joliet_path=joliet_path)

def main():
    html_path = os.path.join(SOURCE_DIR, "index.html")
    if not os.path.isfile(html_path):
        sys.exit(f"Error: index.html not found in {SOURCE_DIR} :(")

    with open(html_path, "r", encoding="utf-8") as f:
        raw_html = f.read().encode("utf-8")

    print(f"[1/5] Processing index.html ({len(raw_html)} bytes!)...")
    original_hash = hashlib.sha256(raw_html).hexdigest()
    chunks = []
    for i in range(0, max(len(raw_html), 1), CHUNK_SIZE):
        chunk = raw_html[i:i + CHUNK_SIZE]
        encrypted = xe(chunk, XOR_KEY)
        chunks.append(base64.b64encode(encrypted))

    print(f"\tSplit into {len(chunks)} encrypted segments")

    manifest = {
        "version": "1.0",
        "chunks": len(chunks),
        "chunk_size": CHUNK_SIZE,
        "original_size": len(raw_html),
        "sha256": original_hash,
    }

    print("[2/5] Building ISO...")
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="HTML_BOOT")

    tmp_dir = os.path.join(SOURCE_DIR, ".build_tmp")
    os.makedirs(tmp_dir, exist_ok=True)

    D_DATA = ("DATA", "data", "data")
    D_SEG = ("SEG", "seg", "seg")
    D_META = ("META", "meta", "meta")
    D_CORE = ("CORE", "core", "core")

    print(f"[3/5] Writing {len(chunks)} segments...")
    for idx, chunk_data in enumerate(chunks):
        fname = f"{idx:04d}.seg"
        tmp_path = os.path.join(tmp_dir, fname)
        with open(tmp_path, "wb") as f:
            f.write(chunk_data)

        afs(iso, tmp_path, [D_DATA, D_SEG],
                      fname.upper(), fname, fname)

    print("[4/5] Writing metadata...")
    m_enc = base64.b64encode(xe(json.dumps(manifest).encode(), XOR_KEY))
    m_tmp = os.path.join(tmp_dir, "manifest.dat")
    with open(m_tmp, "wb") as f:
        f.write(m_enc)

    afs(iso, m_tmp, [D_DATA, D_META],
                  "MANIFEST.DAT", "manifest.dat", "manifest.dat")

    ck = f"SHA256:{original_hash}\nCHUNKS:{len(chunks)}\n".encode()
    ck_enc = base64.b64encode(xe(ck, XOR_KEY))
    ck_tmp = os.path.join(tmp_dir, "verify.dat")
    with open(ck_tmp, "wb") as f:
        f.write(ck_enc)

    afs(iso, ck_tmp, [D_DATA, D_CORE],
                  "VERIFY.DAT", "verify.dat", "verify.dat")

    mk_tmp = os.path.join(tmp_dir, "marker.txt")
    with open(mk_tmp, "w") as f:
        f.write("HTMLBOOT:1.0\n")

    afs(iso, mk_tmp, [D_DATA, D_CORE],
                  "MARKER.TXT", "marker.txt", "marker.txt")

    iso.write(OUTPUT_ISO)
    iso.close()

    import shutil
    shutil.rmtree(tmp_dir, ignore_errors=True)

    size_kb = os.path.getsize(OUTPUT_ISO) / 1024
    total = len(chunks) + 3
    print(f"[5/5] Done! {OUTPUT_ISO} ({size_kb:.1f} KB)")
    print(f"\t{total} files ({len(chunks)} :D")
    print(f"\tSHA256: {original_hash[:16]}...")

if __name__ == "__main__":
    main()