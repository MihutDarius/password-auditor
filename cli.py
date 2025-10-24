import getpass
from pwcheck.checker import check_password_strength

print("🔐 Password Auditor – Verifică puterea parolei tale 🔐\n")

# Folosim getpass pentru a nu afișa parola în clar
password = getpass.getpass("Introdu parola: ")

# Apelăm funcția principală de verificare
score, messages = check_password_strength(password)

print("\nRezultate:")
print(f"Scor de siguranță: {score}/100")

if messages:
    print("Probleme identificate:")
    for msg in messages:
        print(f" - {msg}")
else:
    print("✅ Parola este foarte puternică și nu au fost găsite probleme majore.")
