.PHONY: help install dev run test ingest docker-up docker-down clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2}'

install: ## Install production dependencies
	pip install -r requirements.txt

dev: ## Install dev dependencies
	pip install -r requirements.txt
	pip install pytest pytest-asyncio httpx mypy ruff

run: ## Run the API server
	uvicorn main:app --host 0.0.0.0 --port 8000 --reload

test: ## Run tests
	pytest tests/ -v

ingest: ## Download data and ingest into vector store
	python threat_hunt.py ingest

hunt: ## Interactive hunt (usage: make hunt T=T1486)
	python threat_hunt.py hunt $(T)

search: ## Search techniques (usage: make search Q="ransomware")
	python threat_hunt.py search "$(Q)"

docker-up: ## Start all services with Docker Compose
	docker compose up -d

docker-down: ## Stop all services
	docker compose down

docker-build: ## Build Docker image
	docker compose build

docker-logs: ## View logs
	docker compose logs -f tepes

pull-model: ## Pull Mixtral model into Ollama
	docker compose exec ollama ollama pull mixtral:8x7b-instruct-v0.1-q4_K_M

clean: ## Clean generated files
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .mypy_cache htmlcov .coverage
