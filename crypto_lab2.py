import math
from typing import List, Tuple


# Ukrainian alphabet order per task
UA_ALPHABET = "абвгґдеєжзиіїйклмнопрстуфхцчшщьюя"


def normalize_ua(text: str) -> str:
    return text.lower()


def caesar_shift_ua(text: str, shift: int) -> str:
    res = []
    for ch in text:
        if ch in UA_ALPHABET:
            idx = UA_ALPHABET.index(ch)
            res.append(UA_ALPHABET[(idx + shift) % len(UA_ALPHABET)])
        else:
            res.append(ch)
    return "".join(res)


def caesar_unshift_ua(text: str, shift: int) -> str:
    return caesar_shift_ua(text, -shift)


def build_pairs_table(code_phrase: str) -> Tuple[str, str]:
    # Make top row length = floor(N/2) = 16, bottom = 17, to avoid padding
    top_len = len(UA_ALPHABET) // 2
    seen = set()
    code_phrase = normalize_ua(code_phrase)
    top = []
    for ch in code_phrase:
        if ch in UA_ALPHABET and ch not in seen:
            seen.add(ch)
            top.append(ch)
            if len(top) == top_len:
                break
    if len(top) < top_len:
        for ch in UA_ALPHABET:
            if ch not in seen and len(top) < top_len:
                seen.add(ch)
                top.append(ch)
    bottom = [ch for ch in UA_ALPHABET if ch not in top]
    return ("".join(top), "".join(bottom))


def pairs_cipher_ua(text: str, top: str, bottom: str) -> str:
    res = []
    for ch in text:
        if ch in top:
            res.append(bottom[top.index(ch)])
        elif ch in bottom:
            res.append(top[bottom.index(ch)])
        else:
            res.append(ch)
    return "".join(res)


def rail_fence_encrypt(text: str, rails: int, preserve_spaces: bool = False) -> str:
    # Optionally preserve spaces by keeping positions of spaces
    if preserve_spaces:
        positions = [i for i, ch in enumerate(text) if ch == " "]
        cleaned = text.replace(" ", "")
        enc = rail_fence_encrypt(cleaned, rails, preserve_spaces=False)
        # reinsert spaces
        out = list(enc)
        for pos in positions:
            out.insert(pos, " ")
        return "".join(out)

    if rails <= 1 or rails >= len(text):
        return text
    fence = [[] for _ in range(rails)]
    rail = 0
    direction = 1
    for ch in text:
        fence[rail].append(ch)
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction *= -1
    return "".join("".join(row) for row in fence)


def rail_fence_decrypt(cipher: str, rails: int, preserve_spaces: bool = False) -> str:
    if preserve_spaces:
        positions = [i for i, ch in enumerate(cipher) if ch == " "]
        cleaned = cipher.replace(" ", "")
        dec = rail_fence_decrypt(cleaned, rails, preserve_spaces=False)
        out = list(dec)
        for pos in positions:
            out.insert(pos, " ")
        return "".join(out)

    if rails <= 1 or rails >= len(cipher):
        return cipher
    # mark zigzag pattern positions
    pattern = [0] * len(cipher)
    rail = 0
    direction = 1
    for i in range(len(cipher)):
        pattern[i] = rail
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction *= -1
    # count per rail
    counts = [pattern.count(r) for r in range(rails)]
    # slice ciphertext into rails
    idx = 0
    rails_data = []
    for c in counts:
        rails_data.append(list(cipher[idx:idx + c]))
        idx += c
    # reconstruct
    res = []
    rail_ptr = [0] * rails
    for r in pattern:
        res.append(rails_data[r][rail_ptr[r]])
        rail_ptr[r] += 1
    return "".join(res)


def sort_key_order(key: str, alphabet: str) -> List[int]:
    # Stable sort: map to (letter, original_index)
    items = list(enumerate(key))
    # custom order based on provided alphabet
    order = {ch: i for i, ch in enumerate(alphabet)}
    items_sorted = sorted(items, key=lambda t: (order.get(t[1], 1000), t[0]))
    return [i for i, _ in items_sorted]


def matrix_cipher_encrypt_ua(text: str, m: int, n: int, Km: str, Kn: str, pad_char: str = "х", preserve_spaces: bool = False) -> str:
    def clean(s: str) -> str:
        return "".join(ch for ch in s if ch in UA_ALPHABET)

    if preserve_spaces:
        positions = [i for i, ch in enumerate(text) if ch == " "]
        cleaned = clean(text)
        enc = matrix_cipher_encrypt_ua(cleaned, m, n, Km, Kn, pad_char, preserve_spaces=False)
        out = list(enc)
        for pos in positions:
            out.insert(pos, " ")
        return "".join(out)

    Km = normalize_ua(Km)
    Kn = normalize_ua(Kn)
    text_clean = "".join(ch for ch in normalize_ua(text) if ch in UA_ALPHABET)

    # pad to multiple of m*n
    block_size = m * n
    if len(text_clean) % block_size != 0:
        text_clean += pad_char * (block_size - len(text_clean) % block_size)

    row_order = sort_key_order(Km, UA_ALPHABET)
    col_order = sort_key_order(Kn, UA_ALPHABET)

    # Build inverse order indices
    inv_row = [0] * m
    for new_pos, old_pos in enumerate(row_order):
        inv_row[old_pos] = new_pos
    inv_col = [0] * n
    for new_pos, old_pos in enumerate(col_order):
        inv_col[old_pos] = new_pos

    out = []
    for start in range(0, len(text_clean), block_size):
        block = text_clean[start:start + block_size]
        # fill matrix row-wise
        mat = [[""] * n for _ in range(m)]
        idx = 0
        for i in range(m):
            for j in range(n):
                mat[i][j] = block[idx]
                idx += 1
        # permute rows then cols
        mat_rows_perm = [mat[i] for i in row_order]
        mat_perm = [[row[j] for j in col_order] for row in mat_rows_perm]
        # read by columns
        for j in range(n):
            for i in range(m):
                out.append(mat_perm[i][j])
    return "".join(out)


def matrix_cipher_decrypt_ua(cipher: str, m: int, n: int, Km: str, Kn: str, preserve_spaces: bool = False) -> str:
    if preserve_spaces:
        positions = [i for i, ch in enumerate(cipher) if ch == " "]
        cleaned = cipher.replace(" ", "")
        dec = matrix_cipher_decrypt_ua(cleaned, m, n, Km, Kn, preserve_spaces=False)
        out = list(dec)
        for pos in positions:
            out.insert(pos, " ")
        return "".join(out)

    Km = normalize_ua(Km)
    Kn = normalize_ua(Kn)
    row_order = sort_key_order(Km, UA_ALPHABET)
    col_order = sort_key_order(Kn, UA_ALPHABET)

    # inverse permutations
    inv_row = [0] * m
    for new_pos, old_pos in enumerate(row_order):
        inv_row[old_pos] = new_pos
    inv_col = [0] * n
    for new_pos, old_pos in enumerate(col_order):
        inv_col[old_pos] = new_pos

    block_size = m * n
    out = []
    for start in range(0, len(cipher), block_size):
        block = cipher[start:start + block_size]
        # reconstruct permuted matrix by columns
        mat_perm = [[""] * n for _ in range(m)]
        idx = 0
        for j in range(n):
            for i in range(m):
                mat_perm[i][j] = block[idx]
                idx += 1
        # invert column permutation
        mat_cols_inv = [[None] * n for _ in range(m)]
        for i in range(m):
            for new_j, old_j in enumerate(col_order):
                mat_cols_inv[i][old_j] = mat_perm[i][new_j]
        # invert row permutation
        mat_inv = [[None] * n for _ in range(m)]
        for new_i, old_i in enumerate(row_order):
            mat_inv[old_i] = mat_cols_inv[new_i]
        # read row-wise
        for i in range(m):
            for j in range(n):
                out.append(mat_inv[i][j])
    return "".join(out)


# Four-square cipher (English, 5x5, i=j)
EN_ALPHABET_25 = "abcdefghiklmnopqrstuvwxyz"  # no j


def prepare_key_square(key: str) -> List[List[str]]:
    key = key.lower()
    seen = set()
    order = []
    for ch in key:
        if ch == 'j':
            ch = 'i'
        if ch in EN_ALPHABET_25 and ch not in seen:
            seen.add(ch)
            order.append(ch)
    for ch in EN_ALPHABET_25:
        if ch not in seen:
            order.append(ch)
    # 5x5
    return [order[i * 5:(i + 1) * 5] for i in range(5)]


def find_pos(square: List[List[str]], ch: str) -> Tuple[int, int]:
    if ch == 'j':
        ch = 'i'
    for i in range(5):
        for j in range(5):
            if square[i][j] == ch:
                return i, j
    raise ValueError(f"Char {ch} not in square")


def four_square_encrypt(msg: str, key1: str, key2: str, preserve_spaces: bool = True) -> str:
    ul = [list(EN_ALPHABET_25[i * 5:(i + 1) * 5]) for i in range(5)]
    lr = [list(EN_ALPHABET_25[i * 5:(i + 1) * 5]) for i in range(5)]
    ur = prepare_key_square(key1)
    ll = prepare_key_square(key2)
    # prepare pairs
    letters = [ch for ch in msg.lower() if ch.isalpha()]
    if len(letters) % 2 == 1:
        letters.append(letters[0])
    res_letters = []
    for i in range(0, len(letters), 2):
        a, b = letters[i], letters[i + 1]
        r1, c1 = find_pos(ul, a)
        r2, c2 = find_pos(lr, b)
        res_letters.append(ur[r1][c2])
        res_letters.append(ll[r2][c1])
    if not preserve_spaces:
        return "".join(res_letters)
    # reinsert spaces according to original spacing length
    out = []
    it = iter(res_letters)
    idx_letter = 0
    for ch in msg:
        if ch.isalpha():
            out.append(next(it))
            idx_letter += 1
        else:
            out.append(ch)
    return "".join(out)


def four_square_decrypt(msg: str, key1: str, key2: str) -> str:
    ul = [list(EN_ALPHABET_25[i * 5:(i + 1) * 5]) for i in range(5)]
    lr = [list(EN_ALPHABET_25[i * 5:(i + 1) * 5]) for i in range(5)]
    ur = prepare_key_square(key1)
    ll = prepare_key_square(key2)
    letters = [ch for ch in msg.lower() if ch.isalpha()]
    if len(letters) % 2 == 1:
        letters.append(letters[0])
    res_letters = []
    for i in range(0, len(letters), 2):
        a, b = letters[i], letters[i + 1]
        # a from UR => row from UL, col from LR; b from LL => row from LR, col from UL
        r1, c2 = find_pos(ur, a)
        r2, c1 = find_pos(ll, b)
        res_letters.append(ul[r1][c1])
        res_letters.append(lr[r2][c2])
    return "".join(res_letters)


# ADFGX
ADFGX_HEADERS = ["A", "D", "F", "G", "X"]
# Use the matrix from theoretical section
ADFGX_SQUARE = [
    list("btalp"),
    list("dhozK".lower()),
    list("qfvsn"),
    list("gicux"),
    list("mrewy"),
]


def adfgx_encode_letter(ch: str) -> str:
    if ch == 'j':
        ch = 'i'
    for i in range(5):
        for j in range(5):
            if ADFGX_SQUARE[i][j] == ch:
                return ADFGX_HEADERS[i] + ADFGX_HEADERS[j]
    raise ValueError(f"Letter {ch} not in ADFGX square")


def adfgx_encrypt(msg: str, key: str) -> Tuple[str, str, str]:
    letters = [ch for ch in msg.lower() if ch.isalpha()]
    pairs = "".join(adfgx_encode_letter(ch) for ch in letters)
    # pad to multiple of key length
    klen = len(key)
    if len(pairs) % klen != 0:
        pad_len = klen - (len(pairs) % klen)
        pairs += "X" * pad_len
    # build matrix rows under key
    rows = [pairs[i:i + klen] for i in range(0, len(pairs), klen)]
    # permute columns by key order (alphabetical)
    order = sorted(range(klen), key=lambda i: (key[i], i))
    permuted_cols = ["".join(row[i] for row in rows) for i in order]
    cipher = "".join(permuted_cols)
    return pairs, "\n".join([key, *rows]), cipher


def adfgx_decrypt(cipher: str, key: str) -> str:
    klen = len(key)
    order = sorted(range(klen), key=lambda i: (key[i], i))
    col_len = len(cipher) // klen
    cols = []
    idx = 0
    for _ in order:
        cols.append(cipher[idx:idx + col_len])
        idx += col_len
    # invert column order
    inv_cols = [None] * klen
    for pos, orig_idx in enumerate(order):
        inv_cols[orig_idx] = cols[pos]
    # read row-wise
    rows = ["".join(inv_cols[j][i] for j in range(klen)) for i in range(col_len)]
    pairs = "".join(rows)
    # decode pairs
    # build reverse map
    rev = {}
    for i, r in enumerate(ADFGX_HEADERS):
        for j, c in enumerate(ADFGX_HEADERS):
            rev[r + c] = ADFGX_SQUARE[i][j]
    plain = []
    for i in range(0, len(pairs), 2):
        pair = pairs[i:i + 2]
        if pair in rev:
            plain.append(rev[pair])
    return "".join(plain)


def main():
    last_name_ua = "гоян"
    first_name_ua = "олександр"
    msg_ua = f"вітаємо {last_name_ua} {first_name_ua} із успішним захистом лабораторної роботи"
    msg_ua = normalize_ua(msg_ua)

    # Caesar
    num = 5
    shift = num % 3 + 4  # = 6
    ca_enc = caesar_shift_ua(msg_ua, shift)
    ca_dec = caesar_unshift_ua(ca_enc, shift)

    # Pairs cipher
    code_phrase_pairs = "не довіряй простим фразам"
    top, bottom = build_pairs_table(code_phrase_pairs)
    pairs_enc = pairs_cipher_ua(msg_ua, top, bottom)
    pairs_dec = pairs_cipher_ua(pairs_enc, top, bottom)

    # Rail fence
    h = num % 4 + 4  # = 5
    rf_enc = rail_fence_encrypt(msg_ua.replace("\n", " "), h, preserve_spaces=False)
    rf_enc_spaces = rail_fence_encrypt(msg_ua.replace("\n", " "), h, preserve_spaces=True)
    rf_dec = rail_fence_decrypt(rf_enc, h, preserve_spaces=False)
    rf_dec_spaces = rail_fence_decrypt(rf_enc_spaces, h, preserve_spaces=True)

    # Matrix cipher
    m = 1 % 3 + 5  # date=1 -> 6
    n = 10 % 3 + 5  # month=10 -> 6
    Km = "вектор"
    Kn = "пароль"
    mx_enc = matrix_cipher_encrypt_ua(msg_ua, m, n, Km, Kn, pad_char="х", preserve_spaces=False)
    mx_enc_spaces = matrix_cipher_encrypt_ua(msg_ua, m, n, Km, Kn, pad_char="х", preserve_spaces=True)
    mx_dec = matrix_cipher_decrypt_ua(mx_enc, m, n, Km, Kn, preserve_spaces=False)
    mx_dec_spaces = matrix_cipher_decrypt_ua(mx_enc_spaces.replace(" ", ""), m, n, Km, Kn, preserve_spaces=False)

    # Four-square (English)
    first_en = "oleksandr"
    last_en = "hoian"
    msg_en = (
        f"congratulations {first_en} {last_en} on the successful defence of the laboratory work"
    )
    key1 = "cryptographyfun"  # >=10
    key2 = "datasciencekey"    # >=10
    fs_enc = four_square_encrypt(msg_en, key1, key2, preserve_spaces=True)
    fs_dec = four_square_decrypt(fs_enc, key1, key2)
    # Prepare squares for output
    ur_sq = prepare_key_square(key1)
    ll_sq = prepare_key_square(key2)

    # ADFGX
    adfgx_key = "algorithm"  # >=8
    ad_pairs, ad_rows, ad_cipher = adfgx_encrypt(msg_en, adfgx_key)
    ad_plain = adfgx_decrypt(ad_cipher, adfgx_key)

    lines = []
    lines.append("=== Параметри ===")
    lines.append(f"UA алфавіт: {UA_ALPHABET}")
    lines.append(f"n (Цезар) = {shift}")
    lines.append(f"h (частокіл) = {h}")
    lines.append(f"m x n (матричний) = {m} x {n}, Km='{Km}', Kn='{Kn}'")
    lines.append(f"Шифр пар фраза: '{code_phrase_pairs}'")
    lines.append(f"Парні ряди: top='{top}', bottom='{bottom}'")
    lines.append(f"Four-square ключі: '{key1}', '{key2}' (i=j)")
    lines.append(f"ADFGX ключ: '{adfgx_key}'")
    lines.append("")

    lines.append("=== Вхідні повідомлення ===")
    lines.append("UA: " + msg_ua)
    lines.append("EN: " + msg_en)
    lines.append("")

    lines.append("=== Цезар (UA) ===")
    lines.append("Шифр: " + ca_enc)
    lines.append("Дешифр: " + ca_dec)
    lines.append("")

    lines.append("=== Шифр пар (UA) ===")
    lines.append("Шифр: " + pairs_enc)
    lines.append("Дешифр: " + pairs_dec)
    lines.append("")

    lines.append("=== Частокіл (UA, h=5) ===")
    lines.append("Шифр без пробілів: " + rf_enc)
    lines.append("Шифр з пробілами: " + rf_enc_spaces)
    lines.append("Дешифр без пробілів: " + rf_dec)
    lines.append("Дешифр з пробілами: " + rf_dec_spaces)
    lines.append("")

    lines.append("=== Матричний шифр (UA, 6x6) ===")
    lines.append("Шифр без пробілів: " + mx_enc)
    lines.append("Шифр з пробілами: " + mx_enc_spaces)
    lines.append("Дешифр (із шифру без пробілів): " + mx_dec)
    lines.append("")

    lines.append("=== Four-square (EN) ===")
    lines.append("Шифр: " + fs_enc)
    lines.append("Дешифр (без пробілів): " + fs_dec)
    lines.append("UR квадрат:")
    for r in ur_sq:
        lines.append("".join(r))
    lines.append("LL квадрат:")
    for r in ll_sq:
        lines.append("".join(r))
    lines.append("")

    lines.append("=== ADFGX (EN) ===")
    lines.append("Пари: " + ad_pairs)
    lines.append("Матриця під ключем:\n" + ad_rows)
    lines.append("Шифр: " + ad_cipher)
    lines.append("Дешифр (без пробілів): " + ad_plain)

    with open("results.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print("Results written to results.txt (UTF-8).")


if __name__ == "__main__":
    main()


