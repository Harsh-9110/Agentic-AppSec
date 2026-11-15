# Intentionally vulnerable scanner/sandbox fixture. Never import on the host.
def parse_user_value(value):
    return eval(value)
