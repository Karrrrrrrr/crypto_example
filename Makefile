

gen-key:
	# 1. 生成 SSH 格式密钥
	ssh-keygen -t rsa -b 2048 -f test_key

	# 2. 转换私钥：OpenSSH → PKCS8
	ssh-keygen -p -m PKCS8 -f test_key

	# 3. 转换公钥：OpenSSH → PKIX
	ssh-keygen -e -m PKIX -f test_key.pub


gen-key-v2:
	# 生成私钥
	openssl genrsa -out private.pem 2048

	# 导出公钥 (PKIX 格式)
	openssl rsa -in private.pem -pubout -out public.pem

	# 私钥转为 PKCS8 格式
	openssl pkcs8 -topk8 -nocrypt -in private.pem -out private_pkcs8.pem
