# SYNTHETIC SUSPICIOUS SAMPLE (not real malware) - hex decode with compile/exec
code_str = bytes.fromhex("7072696e74282773796e74682729").decode("utf-8")
exec(compile(code_str, "<string>", "exec"))
