# Defensive AI Agents Prompts: shortcuts. Run `make help`.
.PHONY: help install all claude opencode codex project uninstall list update validate catalog index

help:
	@echo "make install    auto-detect agents and install all skills"
	@echo "make all        install for Claude Code, OpenCode and Codex"
	@echo "make claude | opencode | codex"
	@echo "make project    install into ./.claude, ./.opencode and ./.agents (copies)"
	@echo "make uninstall  remove installed skills from all agents"
	@echo "make list       list skills"
	@echo "make update     git pull and reinstall"
	@echo "make validate   lint all skills"
	@echo "make index      lint and regenerate catalog, integrations index and marketplace"
	@echo "Filters: make claude ARGS='--category soc-operations'"

install:   ; ./install.sh $(ARGS)
all:       ; ./install.sh --target all $(ARGS)
claude:    ; ./install.sh --target claude $(ARGS)
opencode:  ; ./install.sh --target opencode $(ARGS)
codex:     ; ./install.sh --target codex $(ARGS)
project:   ; ./install.sh --target all --scope project --mode copy $(ARGS)
uninstall: ; ./install.sh --target all --uninstall $(ARGS)
list:      ; ./scripts/install.sh --list $(ARGS)
update:    ; ./install.sh --update $(ARGS)
validate:  ; python3 scripts/validate.py
catalog:   ; python3 scripts/validate.py --catalog
index:     ; python3 scripts/build_index.py
