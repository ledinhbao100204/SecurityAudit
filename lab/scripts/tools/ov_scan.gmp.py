# gvm-script: tạo (hoặc dùng lại) credential + target + task quét có xác thực 5 máy đích rồi bắt đầu quét.
# Chạy qua container gvm-tools trên tools-01 (xem lab/scripts/tools/openvas_scan.sh). Tham số: <mật khẩu lab>
import sys
from gvm.protocols.gmp.requests.v225 import AliveTest, CredentialType

LAB_PW = args.script[1]
HOSTS = ["10.10.10.21", "10.10.10.22", "10.10.10.31", "10.10.10.41", "10.10.10.51"]
FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
ALL_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"


def find(kind, name):
    resp = getattr(gmp, f"get_{kind}s")(filter_string=f'name="{name}" rows=-1')
    for el in resp.findall(kind):
        if el.findtext("name") == name:
            return el.get("id")
    return None


def created_id(resp):
    return resp.get("id")


ssh = find("credential", "secaudit-ssh") or created_id(gmp.create_credential(
    "secaudit-ssh", CredentialType.USERNAME_PASSWORD, login="vu", password=LAB_PW))
smb = find("credential", "secaudit-smb") or created_id(gmp.create_credential(
    "secaudit-smb", CredentialType.USERNAME_PASSWORD, login="vu", password=LAB_PW))
target = find("target", "secaudit-lab-5") or created_id(gmp.create_target(
    "secaudit-lab-5", hosts=HOSTS, port_list_id=ALL_IANA_TCP, ssh_credential_id=ssh, ssh_credential_port=22,
    smb_credential_id=smb, alive_test=AliveTest.CONSIDER_ALIVE))
task = find("task", "secaudit-lab-5") or created_id(gmp.create_task(
    "secaudit-lab-5", config_id=FULL_AND_FAST, target_id=target, scanner_id=OPENVAS_SCANNER))
resp = gmp.start_task(task)
print("TASK", task, "REPORT", resp.findtext("report_id"))
