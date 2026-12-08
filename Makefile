.DEFAULT_GOAL := all

io ?= epoll
CFLAGS ?= -g -m64 -std=c++17 -O2 -march=native
LDLIBS ?= -lpthread
CPPFLAGS += -I. -Isrc -Isrc/platform/linux

obj_dir := build/linux/$(io)/obj
platform_src := src/platform/linux/socket_ops.cpp
core_src := aes.cpp global.cpp

ifeq ($(io),epoll)
target_dir ?= bin
io_src := src/io/epoll/epoll_loop.cpp
echo_src := $(core_src) $(io_src)
else ifeq ($(io),select)
target_dir ?= build/linux/select/bin
platform_src += src/io/select/select_linux.cpp
io_src := src/io/select/select_loop.cpp
else
$(error io must be epoll or select)
endif

all_objects :=
executables :=

define app
$(1)_sources := src/apps/$(1)/main.cpp src/apps/$(1)/$(2)_$(io).cpp $(3)
$(1)_objects := $$(patsubst %.cpp,$$(obj_dir)/%.o,$$($(1)_sources))
all_objects += $$($(1)_objects)
executables += $$(target_dir)/$(1)

$$(target_dir)/$(1): $$($(1)_objects)
	@mkdir -p $$(@D)
	$$(CXX) $$(LDFLAGS) $$^ $$(LDLIBS) -o $$@
endef

$(eval $(call app,lfrp_tunnel,tunnel,$(core_src) $(platform_src) $(io_src)))
$(eval $(call app,lfrp_client,client,$(core_src) $(platform_src) $(io_src)))
$(eval $(call app,lfrp_server,server,$(core_src) $(platform_src) $(io_src)))
$(eval $(call app,echo_client,client,$(platform_src) $(echo_src)))
$(eval $(call app,echo_server,server,$(platform_src) $(echo_src)))

.PHONY: all clean
all: $(executables)

$(obj_dir)/%.o: %.cpp
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

-include $(sort $(all_objects:.o=.d))

clean:
	$(RM) $(sort $(all_objects) $(all_objects:.o=.d)) $(executables)
