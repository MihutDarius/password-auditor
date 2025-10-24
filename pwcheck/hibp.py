import hashlib
import requests

HIBP_URL = "https://api.pwnedpasswords.com/range/"

def sha1_hex(s: str) -> str:
    """
    Calculează amprenta SHA1 a parolei în format HEX (majuscule).
    """
    return hashlib.sha1(s.encode("utf-8")).hexdigest().upper()


def check_pwned(password: str):
    """
    Verifică dacă parola a apărut în breșe de date (Have I Been Pwned API).
    Metoda folosește k-anonymity — trimite doar primele 5 caractere din hash.
    Returnează numărul de apariții sau None dacă nu s-a putut verifica.
    """
    try:
        h = sha1_hex(password)
        prefix, suffix = h[:5], h[5:]
        # trimitem doar prefixul către API
        resp = requests.get(HIBP_URL + prefix, timeout=5)
        resp.raise_for_status()

        # căutăm sufixul în lista primită
        for line in resp.text.splitlines():
            suf, cnt = line.split(":")
            if suf == suffix:
                return int(cnt)
        return 0
    except requests.RequestException:
        # eroare de rețea (nu blocăm aplicația)
        return None
