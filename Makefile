.PHONY: help build test book clean_book docs

IMAGE_VERSION ?= latest
IMAGE_ARCH ?= "linux/amd64,linux/arm64"
CONTAINER_BUILD_ARGS ?=
CONTAINER_TOOL ?= docker
CONTAINER_TOOL_ARGS ?=
MARKDOWN_FORMAT_ARGS ?= --options-line-width=100

.DEFAULT: help
help:
	@fgrep -h "##" $(MAKEFILE_LIST) | fgrep -v fgrep | sed -e 's/\\$$//' | sed -e 's/##/\n\t/'


.PHONY: prep
prep: ## run things before push/release/etc
prep:
	mise run check
	cargo outdated -R
	cargo audit

.PHONY: coverage
coverage: ## Generate coverage report
coverage:
	cargo tarpaulin --out Html
    echo "Coverage file at file://$(PWD)/tarpaulin-report.html"