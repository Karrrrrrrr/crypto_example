.PHONY: install run-aes run-rsa clean

install:
	pip install -r requirements.txt

run-aes: install
	python aes_example.py

run-rsa: install
	python rsa_example.py

clean:
	@rm -rf __pycache__ *.pyc
