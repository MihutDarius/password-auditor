from pwcheck.hibp import check_pwned

def check_password_strength(password):
    """
    Verifică puterea parolei și întoarce un scor (0-100) și o listă de probleme.
    """

    score = 100
    issues = []

    # 1️⃣ Lungimea parolei
    if len(password) < 8:
        issues.append("Parola este prea scurtă (minim 8 caractere).")
        score -= 30

    # 2️⃣ Tipuri de caractere folosite
    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in "!@#$%^&*()-_=+[{]}\\|;:'\",<.>/?`~" for c in password)

    types = sum([has_lower, has_upper, has_digit, has_symbol])
    if types < 2:
        issues.append("Folosește cel puțin 2 tipuri de caractere (majuscule, minuscule, cifre, simboluri).")
        score -= 20

    # 3️⃣ Verificare parole comune
    try:
        with open("pwcheck/common_passwords.txt", "r") as f:
            common = [x.strip().lower() for x in f]
            if password.lower() in common:
                issues.append("Parola este foarte comună și nesigură.")
                score = min(score, 10)
    except FileNotFoundError:
        issues.append("Fișierul common_passwords.txt lipsește – nu s-au putut verifica parolele comune.")

    # 4️⃣ Verificare online HIBP
    count = check_pwned(password)
    if count is None:
        issues.append("Nu s-a putut verifica dacă parola a apărut în baze de date compromise (offline).")
    elif count > 0:
        issues.append(f"Parola a fost găsită în {count} baze de date compromise!")
        score = min(score, 25)

    # 5️⃣ Ajustare scor minim
    score = max(score, 0)

    return score, issues
