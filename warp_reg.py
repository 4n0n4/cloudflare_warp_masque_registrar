from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
import argparse
import base64
import datetime
import json
import os
import random
import requests
import string
import sys

API_URL = "https://api.cloudflareclient.com"
API_VERSION = "v0a4471"
DEFAULT_MODEL = "PC"
DEFAULT_LOCALE = "en_US"
HEADERS = {
    "User-Agent": "WARP for Android",
    "CF-Client-Version": "a-6.35-4471",
    "Content-Type": "application/json; charset=UTF-8",
    "Connection": "Keep-Alive"
}
H2_V4_DEFAULT = "162.159.198.2"
H2_V6_DEFAULT = "2606:4700:103::2"


def generate_random_serial():
    """Generate a random 8-byte hexadecimal serial."""
    return ''.join(random.choices(string.hexdigits.lower(), k=16))


def generate_random_wg_pubkey():
    """Generate a random 32-byte public key in Base64."""
    return base64.b64encode(os.urandom(32)).decode()


def current_time_as_cf_string():
    """Get current time formatted for Cloudflare API using timezone-aware objects."""
    utc_now = datetime.datetime.now(datetime.UTC)
    return utc_now.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + '-00:00'


def generate_ec_key_pair():
    """
    Generate an EC private key (P-256) and return it serialized in DER format.
    """
    private_key = ec.generate_private_key(ec.SECP256R1(), backend=default_backend())
    private_key_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    public_key = private_key.public_key()
    public_key_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_key_der, public_key_der


def load_pubkey_from_config_private_key(b64_private_der):
    """
    Load EC private key from Base64 DER and return public key in DER (SubjectPublicKeyInfo).
    """
    priv_der = base64.b64decode(b64_private_der)
    private_key = serialization.load_der_private_key(priv_der, password=None, backend=default_backend())
    public_key = private_key.public_key()
    public_key_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return public_key_der


def register(model, locale, accept_tos=False, jwt=None):
    """
    Register a new user account via Cloudflare's API.
    If jwt is provided, it will be sent as CF-Access-Jwt-Assertion (ZeroTrust).
    """
    wg_key = generate_random_wg_pubkey()
    serial = generate_random_serial()

    if not accept_tos:
        accept_tos_input = input("You must accept the Terms of Service (https://www.cloudflare.com/application/terms/) to register. Do you agree? (y/n): ")
        if accept_tos_input.lower() != 'y':
            raise Exception("User did not accept TOS")

    data = {
        "key": wg_key,
        "install_id": "",
        "fcm_token": "",
        "tos": current_time_as_cf_string(),
        "model": model,
        "serial_number": serial,
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": locale,
    }

    headers = HEADERS.copy()
    if jwt:
        headers["CF-Access-Jwt-Assertion"] = jwt

    response = requests.post(f"{API_URL}/{API_VERSION}/reg", headers=headers, json=data, timeout=10)

    if not response.ok:
        print(f"Error during registration: {response.status_code}, {response.text}")
        response.raise_for_status()

    return response.json()


def enroll_key(account_data, pub_key_der, device_name=None):
    """
    Enroll a device key by sending the public key to Cloudflare's API.
    """
    device_update = {
        "key": base64.b64encode(pub_key_der).decode(),
        "key_type": "secp256r1",
        "tunnel_type": "masque"
    }

    if device_name:
        device_update["name"] = device_name

    response = requests.patch(
        f"{API_URL}/{API_VERSION}/reg/{account_data['id']}",
        headers={**HEADERS, "Authorization": f"Bearer {account_data['token']}",
        },
        json=device_update,
        timeout=10
    )

    if not response.ok:
        print(f"Error during key enrollment: {response.status_code}, {response.text}")
        response.raise_for_status()

    return response.json()


def run_register_flow(
    model,
    locale,
    device_name,
    config_path,
    raw_output,
    manual_ipv4,
    manual_ipv6,
    skip_tos,
    jwt,
    h2_v4,
    h2_v6
):
    if jwt:
        print(f"Registering with locale {locale} and model {model} using JWT auth")
    else:
        print(f"Registering with locale {locale} and model {model}")

    print("Starting registration...")
    account_data = register(model, locale, accept_tos=skip_tos, jwt=jwt)

    if raw_output:
        print("Raw response from registration:")
        print(json.dumps(account_data, indent=2))

    print("Generating EC key pair...")
    priv_key_der, pub_key_der = generate_ec_key_pair()

    print("Enrolling key...")
    updated_account_data = enroll_key(account_data, pub_key_der, device_name=device_name)

    if raw_output:
        print("Raw response from key enrollment:")
        print(json.dumps(updated_account_data, indent=2))

    # Prepare config
    try:
        endpoint_v4_auto = updated_account_data["config"]["peers"][0]["endpoint"]["v4"]
        endpoint_v6_auto = updated_account_data["config"]["peers"][0]["endpoint"]["v6"]
        endpoint_pub_key = updated_account_data["config"]["peers"][0]["public_key"]
        ipv4_addr = updated_account_data["config"]["interface"]["addresses"]["v4"]
        ipv6_addr = updated_account_data["config"]["interface"]["addresses"]["v6"]
        license_val = updated_account_data.get("account", {}).get("license", "")
        acc_id = updated_account_data["id"]
    except Exception as e:
        print(f"Unexpected response structure: {e}")
        raise

    config_data = {
        "private_key": base64.b64encode(priv_key_der).decode(),
        "endpoint_v4": manual_ipv4 if manual_ipv4 else endpoint_v4_auto[:-2],
        "endpoint_v6": manual_ipv6 if manual_ipv6 else endpoint_v6_auto[1:-3],
        "endpoint_h2_v4": h2_v4,
        "endpoint_h2_v6": h2_v6,
        "endpoint_pub_key": endpoint_pub_key,
        "license": license_val,
        "id": acc_id,
        "access_token": account_data["token"],
        "ipv4": ipv4_addr,
        "ipv6": ipv6_addr,
    }

    print("Saving config...")
    with open(config_path, 'w') as f:
        json.dump(config_data, f, indent=2)

    print(f"Registration complete! Config saved to {config_path}")


def _is_invalid_pubkey_error(response):
    # Пытаемся понять ошибку по JSON от API; иначе ищем по тексту
    try:
        data = response.json()
        errs = data.get("errors") or []
        if isinstance(errs, list):
            for err in errs:
                msg = str(err.get("message", "")).lower()
                if "invalid public key" in msg:
                    return True
    except Exception:
        pass
    try:
        if "invalid public key" in (response.text or "").lower():
            return True
    except Exception:
        pass
    return False


def run_enroll_flow(
    config_path,
    device_name,
    raw_output,
    manual_ipv4,
    manual_ipv6,
    regen_key,
    h2_v4,
    h2_v6
):
    print("Enroll-only mode: re-enrolling existing key from config")

    if not os.path.exists(config_path):
        print(f"Config file not found: {config_path}")
        sys.exit(1)

    with open(config_path, 'r') as f:
        cfg = json.load(f)

    for field in ("private_key", "id", "access_token"):
        if field not in cfg or not cfg[field]:
            print(f"Missing required field '{field}' in config")
            sys.exit(1)

    account_data = {
        "id": cfg["id"],
        "token": cfg["access_token"]
    }

    # Подготовим ключи для попытки enroll
    priv_key_der = None
    pub_key_der = None

    if regen_key:
        print("Regenerating key pair as requested by --regen-key...")
        priv_key_der, pub_key_der = generate_ec_key_pair()
    else:
        try:
            pub_key_der = load_pubkey_from_config_private_key(cfg["private_key"])
            priv_key_der = base64.b64decode(cfg["private_key"])
        except Exception as e:
            print(f"Failed to load private key from config: {e}")
            print("Tip: try again with --regen-key")
            sys.exit(1)

    def try_enroll(pub_der):
        try:
            return enroll_key(account_data, pub_der, device_name=device_name), None
        except requests.exceptions.HTTPError as e:
            return None, e

    print("Enrolling key...")
    updated_account_data, http_err = try_enroll(pub_key_der)

    # Обработка ошибки "Invalid public key" с предложением регена
    if http_err is not None:
        resp = http_err.response
        if resp is not None and _is_invalid_pubkey_error(resp) and not regen_key:
            ans = input("Invalid public key detected. Regenerate key? (y/n): ").strip().lower()
            if ans == 'y':
                print("Regenerating key pair...")
                priv_key_der, pub_key_der = generate_ec_key_pair()
                print("Re-enrolling device key with new key pair...")
                updated_account_data, http_err = try_enroll(pub_key_der)

        # Если после регена всё ещё ошибка — выходим
        if http_err is not None:
            try:
                err_text = http_err.response.text
            except Exception:
                err_text = str(http_err)
            print(f"Failed to enroll key: {http_err}. Response: {err_text}")
            sys.exit(1)

    if raw_output:
        print("Raw response from enroll:")
        print(json.dumps(updated_account_data, indent=2))

    # Обновим конфиг (сохраняя новый приватный ключ, если он был регенерирован)
    try:
        endpoint_v4_auto = updated_account_data["config"]["peers"][0]["endpoint"]["v4"]
        endpoint_v6_auto = updated_account_data["config"]["peers"][0]["endpoint"]["v6"]
        endpoint_pub_key = updated_account_data["config"]["peers"][0]["public_key"]
        ipv4_addr = updated_account_data["config"]["interface"]["addresses"]["v4"]
        ipv6_addr = updated_account_data["config"]["interface"]["addresses"]["v6"]
        license_val = updated_account_data.get("account", {}).get("license", cfg.get("license", ""))
        acc_id = updated_account_data.get("id", cfg["id"])
    except Exception as e:
        print(f"Unexpected response structure: {e}")
        raise

    # Если мы регенерировали ключ (или запустили с --regen-key), priv_key_der содержит актуальный ключ.
    # Иначе это старый ключ, декодированный из конфига — тоже ок.
    out_private_key_b64 = base64.b64encode(priv_key_der).decode()

    new_config = {
        "private_key": out_private_key_b64,
        "endpoint_v4": manual_ipv4 if manual_ipv4 else endpoint_v4_auto[:-2],
        "endpoint_v6": manual_ipv6 if manual_ipv6 else endpoint_v6_auto[1:-3],
        "endpoint_h2_v4": h2_v4,
        "endpoint_h2_v6": h2_v6,
        "endpoint_pub_key": endpoint_pub_key,
        "license": license_val,
        "id": acc_id,
        "access_token": cfg["access_token"],  # токен не меняется
        "ipv4": ipv4_addr,
        "ipv6": ipv6_addr,
    }

    print("Saving updated config...")
    with open(config_path, 'w') as f:
        json.dump(new_config, f, indent=2)

    print(f"Enroll complete! Config saved to {config_path}")


def main():
    parser = argparse.ArgumentParser(description="Cloudflare Warp CLI Registration")
    parser.add_argument("-s", "--skip-tos", action="store_true", help="Skip Terms of Service agreement")
    parser.add_argument("-l", "--locale", type=str, default=DEFAULT_LOCALE, help="Locale (default: en_US)")
    parser.add_argument("-m", "--model", type=str, default=DEFAULT_MODEL, help="Model (default: PC)")
    parser.add_argument("-n", "--name", type=str, help="Device name")
    parser.add_argument("-c", "--config", type=str, default="config.json", help="Path to save the config file (default: config.json)")
    parser.add_argument("-r", "--raw-output", action="store_true", help="Print raw JSON response for debugging")
    parser.add_argument("-4", "--ipv4", type=str, help="Manually set the IPv4 endpoint")
    parser.add_argument("-6", "--ipv6", type=str, help="Manually set the IPv6 endpoint")
    parser.add_argument("-e", "--enroll", action="store_true", help="Enroll existing key from config (no registration)")
    parser.add_argument("-j", "--jwt", type=str, help="ZeroTrust team token (CF-Access-Jwt-Assertion)")
    parser.add_argument("-k", "--regen-key", action="store_true", help="Regenerate the key pair before enrolling or if server reports 'Invalid public key'")
    parser.add_argument("--h2-v4", type=str, default=H2_V4_DEFAULT, help=f"HTTP/2 IPv4 endpoint (default: {H2_V4_DEFAULT})")
    parser.add_argument("--h2-v6", type=str, default=H2_V6_DEFAULT, help=f"HTTP/2 IPv6 endpoint (default: {H2_V6_DEFAULT})")

    args = parser.parse_args()

    model = args.model
    locale = args.locale
    skip_tos = args.skip_tos
    device_name = args.name
    config_path = args.config
    raw_output = args.raw_output
    manual_ipv4 = args.ipv4
    manual_ipv6 = args.ipv6
    enroll_only = args.enroll
    jwt = args.jwt
    regen_key = args.regen_key
    h2_v4 = args.h2_v4
    h2_v6 = args.h2_v6

    if enroll_only:
        if jwt:
            print("Warning: --jwt is ignored in --enroll mode (uses access_token from config)")
        run_enroll_flow(config_path, device_name, raw_output, manual_ipv4, manual_ipv6, regen_key, h2_v4, h2_v6)
        return

    run_register_flow(model, locale, device_name, config_path, raw_output, manual_ipv4, manual_ipv6, skip_tos, jwt, h2_v4, h2_v6)


if __name__ == "__main__":
    main()
