.PHONY: install run-aes run-rsa clean

install:
	npm install

run-aes: install
	node aes.js

run-rsa: install
	node rsa.js

clean:
	@rm -rf node_modules package-lock.json
