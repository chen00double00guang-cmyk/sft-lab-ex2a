# =============================================================================
# 顶层 Makefile —— 实验 2A 七题统一构建入口
# 用法：
#   source ../envsetup.sh （或在 src 内 source envsetup.sh 后）
#   make            # 构建全部题目
#   make checksec   # 输出全部题目保护面
#   make clean      # 清理全部产物
# =============================================================================

CHALLENGE_DIRS := $(sort $(dir $(wildcard challenges/*/Makefile)))

.PHONY: all checksec clean $(CHALLENGE_DIRS)

all: $(CHALLENGE_DIRS)

$(CHALLENGE_DIRS):
	$(MAKE) -C $@ $(MAKECMDGOALS)

checksec clean:
	@for d in $(CHALLENGE_DIRS); do \
		$(MAKE) -C $$d $@ || exit 1; \
	done
