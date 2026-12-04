# RAT Flea Cortex POC
.PHONY: help install run test docker demo clean

help:
	@echo "RAT Flea Cortex POC"
	@echo "  make install   - create venv and install backend deps"
	@echo "  make run       - run the API + console at http://localhost:8000"
	@echo "  make test      - run the engine test suite"
	@echo "  make docker    - build and run via docker compose"
	@echo "  make demo      - run, then print the key endpoints to try"

install:
	cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

run:
	cd backend && . .venv/bin/activate && uvicorn app.main:app --reload --port 8000

test:
	cd backend && . .venv/bin/activate && pytest -q

docker:
	docker compose up --build

demo:
	@echo "Console:      http://localhost:8000/"
	@echo "API docs:     http://localhost:8000/api/docs"
	@echo "Overview:     http://localhost:8000/api/overview"
	@echo "Incidents:    http://localhost:8000/api/incidents"
	@echo "Exec report:  http://localhost:8000/api/reports/executive?period=Monthly&fmt=markdown"

clean:
	rm -rf backend/.venv backend/**/__pycache__ backend/.pytest_cache
