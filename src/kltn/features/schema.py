"""Versioned feature schema.

Moi dac trung thuoc 1 nhom. Nhom ``size`` va ``selection_biased`` duoc tach rieng de
thi nghiem ablation: kiem tra mo hinh co hoc "duong tat" theo kich thuoc goi hay theo
tieu chi chon mau (vi du goi lanh tinh duoc chon bat buoc phai co repository).
"""

FEATURE_SCHEMA_VERSION = "0.1"

FEATURE_GROUPS: dict[str, list[str]] = {
    # Ma duoc kich hoat luc cai dat
    "install": [
        "has_install_script",  # npm: preinstall/install/postinstall
        "install_script_runs_file",  # npm: script goi node/python/sh chay mot file
        "install_script_network",  # npm: script co curl/wget/http
        "has_setup_py",  # PyPI
        "setup_py_dangerous_calls",  # so loi goi nguy hiem trong setup.py
        "setup_py_has_cmdclass",  # ghi de lenh install
    ],
    # Hanh vi nguy hiem trong toan bo ma nguon
    "behavior": [
        "n_process_exec",
        "n_dynamic_eval",
        "n_network",
        "n_env_access",
        "n_sensitive_paths",
        "n_urls",
        "n_ip_literals",
        "n_suspicious_hosts",
    ],
    # Lam roi va ma hoa
    "obfuscation": [
        "n_long_base64",
        "max_base64_len",
        "n_long_hex",
        "n_decode_calls",
        "n_decoded_suspicious",  # tu khoa nguy hiem tim thay sau khi giai ma base64
        "max_line_len",
        "n_minified_files",
        "max_string_entropy",
    ],
    # Metadata trong package.json / PKG-INFO
    "metadata": [
        "has_description",
        "has_license",
        "n_dependencies",
    ],
    # Kich thuoc: tach rieng de kiem tra duong tat
    "size": [
        "n_files",
        "n_code_files",
        "total_bytes",
        "code_bytes",
        "max_file_bytes",
        "py_files_outside_setup",
    ],
    # Bi anh huong boi cach chon mau lanh tinh: KHONG dung trong mo hinh chinh
    "selection_biased": [
        "has_repository",
    ],
}

FEATURE_NAMES: list[str] = [name for group in FEATURE_GROUPS.values() for name in group]
