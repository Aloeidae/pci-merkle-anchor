COBC ?= cobc
COBOL_BIN = cobol/bin/pan-tokenizer

.PHONY: build-cobol test demo clean

build-cobol:
	mkdir -p cobol/bin
	$(COBC) -x -I cobol/copybooks cobol/src/pan-tokenizer.cob -o $(COBOL_BIN)

test:
	cd anchor && npm test

demo:
	cd anchor && node src/cli.js process ../sample-data/clearing-batch-001.dat --out ../out
	cd anchor && node src/cli.js verify ../out/proofs.json ../out/anchor-receipt.json --index 0

clean:
	rm -rf cobol/bin out
