
import getpass

from werkzeug.security import generate_password_hash
from app import get_profile_db


def main():

    print("\n===== SENTINEL AI ADMIN ACCOUNT SETUP =====\n")

    username = input("Enter admin username: ").strip()

    if not username:
        print("Username cannot be empty.")
        return

    password = getpass.getpass("Enter admin password: ")
    confirm_password = getpass.getpass("Confirm admin password: ")

    if len(password) < 12:
        print("Password must contain at least 12 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    password_hash = generate_password_hash(password)

    try:

        with get_profile_db() as connection:

            connection.execute(
                """
                INSERT INTO admin_users (username, password_hash)
                VALUES (?, ?)
                """,
                (username, password_hash)
            )

        print("\nAdmin account created successfully!")

    except Exception as error:

        if "UNIQUE constraint failed" in str(error):
            print("\nThis username already exists.")
        else:
            print("\nAdmin account creation failed:", error)


if __name__ == "__main__":
    main()
