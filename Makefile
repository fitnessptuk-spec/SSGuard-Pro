.PHONY: install user-install service plugin plugin-remove test lint clean

PLUGIN_ID := snax2.ssguard-pro
PLUGIN_DIR := $(HOME)/.config/omarchy/plugins/$(PLUGIN_ID)

# system-wide install (asks for sudo)
install:
	sudo ./install.sh

# per-user install (~/.local), no root needed
user-install:
	./install.sh --user

# system-wide install + systemd service
service:
	sudo ./install.sh --service

# Omarchy bar widget: copy the plugin into the shell's plugin folder and put it on the bar
plugin:
	rm -rf "$(PLUGIN_DIR)"
	mkdir -p "$(PLUGIN_DIR)"
	cp manifest.json "$(PLUGIN_DIR)/"
	cp -r omarchy-plugin "$(PLUGIN_DIR)/"
	omarchy plugin validate "$(PLUGIN_DIR)"
	omarchy bar put $(PLUGIN_ID) --section right

plugin-remove:
	-omarchy plugin disable $(PLUGIN_ID)
	rm -rf "$(PLUGIN_DIR)"

# unit tests (daemon in Python; plugin logic in Node when it is installed)
test:
	python3 -m unittest discover -s tests -v
	@if command -v node >/dev/null; then node --test tests/plugin; else echo "node not found – skipping plugin tests"; fi

# QML lint against the installed Omarchy shell (settings: omarchy-plugin/.qmllint.ini).
# The shell's modules are imported as qs.*, so qmllint needs a folder holding a
# "qs" link to the shell; -I "$OMARCHY_PATH/shell" alone cannot resolve them.
OMARCHY_PATH ?= /usr/share/omarchy
QMLLINT ?= $(shell command -v qmllint 2>/dev/null || echo /usr/lib/qt6/bin/qmllint)
lint:
	@root=$$(mktemp -d) && ln -s "$(OMARCHY_PATH)/shell" "$$root/qs" && \
	  "$(QMLLINT)" -I "$$root" -I "$(OMARCHY_PATH)/shell" omarchy-plugin/*.qml; \
	  status=$$?; rm -rf "$$root"; [ $$status -eq 0 ] && echo "qmllint: clean"; exit $$status

clean:
	find . -type d -name '__pycache__' -exec rm -rf {} + 2>/dev/null || true
	rm -f smoke.out smoke-events.jsonl
