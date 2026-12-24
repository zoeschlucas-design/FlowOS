# Zoesch Technologies — FlowOS Milestone 1 Reproducible Build
.PHONY: all clean image test theme fonts

FLOW_REPO ?= /workspace/flow-clean

all: image

theme:
	@if [ -x "$(FLOW_REPO)/build/bin/flowc" ] && [ -f "$(FLOW_REPO)/docs/course/run-example.sh" ]; then 		sh "$(FLOW_REPO)/docs/course/run-example.sh" flow/theme.flow > shared/include/flow_theme_gen.h; 	else 		echo "Using checked-in shared/include/flow_theme_gen.h (Flow toolchain not at $(FLOW_REPO))"; 	fi

fonts:
	python3 scripts/gen-font-atlas.py shared/graphics/flow_font_data.h

image: theme fonts
	bash scripts/build-image.sh

test: image
	bash scripts/test-qemu-boot.sh

clean:
	rm -rf build
