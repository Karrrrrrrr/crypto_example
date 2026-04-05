

gen-key:
	# 1. 生成 SSH 格式密钥
	ssh-keygen -t rsa -b 2048 -f test_key

	# 2. 转换私钥：OpenSSH → PKCS8
	ssh-keygen -p -m PKCS8 -f test_key

	# 3. 转换公钥：OpenSSH → PKIX
	ssh-keygen -e -m PKIX -f test_key.pub
