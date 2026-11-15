# Intentionally unsafe scanner input. Never import or execute this fixture.
import subprocess


def evaluate_user_input(user_input):
    return eval(user_input)


def run_user_command(user_input):
    return subprocess.run(user_input, shell=True)
