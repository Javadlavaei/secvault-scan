.PHONY: all cpp test bench backend-test lint frontend-build clean

all: cpp test

cpp:
	$(MAKE) -C engine-cpp lib

test:
	$(MAKE) -C engine-cpp test
	PYTHONPATH=backend/src pytest -v backend/tests

bench:
	$(MAKE) -C engine-cpp bench

lint:
	ruff check backend/src backend/tests

frontend-build:
	cd frontend && npm ci --no-audit --no-fund && npx tsc --noEmit && npm run build

clean:
	$(MAKE) -C engine-cpp clean
	rm -rf frontend/dist frontend/node_modules backend/.pytest_cache backend/.ruff_cache
