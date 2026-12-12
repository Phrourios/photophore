from app.auth import create_user


def make_user(conn, username, password="passwordpassword1", is_admin=0):
    return create_user(conn, username, password, is_admin)