.DEFAULT_GOAL := all

io ?= epoll
CFLAGS ?= -g -m64 -std=c++17 -O2 -march=native
LDLIBS ?= -lpthread
repo_root := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
build_dir := $(repo_root)/build/linux/$(io)
obj_dir := $(build_dir)/obj
target_dir ?= $(build_dir)/bin

CPPFLAGS += -I$(repo_root)/src -I$(repo_root)/src/platform/linux

platform_src := src/platform/linux/socket_ops.cpp
packet_src := src/core/crypto/aes.cpp src/core/protocol/packet.cpp src/core/packet_buffer.cpp
core_src := $(packet_src) src/core/logging.cpp src/io/socket_state.cpp \
	src/io/packet_stream.cpp src/io/sequence_state.cpp src/io/socket_connect.cpp

ifeq ($(io),epoll)
io_src := src/io/epoll/epoll_loop.cpp
echo_src := $(core_src) $(io_src)
else ifeq ($(io),select)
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

$(eval $(call app,lfrp_tunnel,tunnel,$(core_src) $(platform_src) $(io_src) src/apps/lfrp_tunnel/tunnel_connections.cpp))
$(eval $(call app,lfrp_client,client,$(core_src) $(platform_src) $(io_src)))
$(eval $(call app,lfrp_server,server,$(core_src) $(platform_src) $(io_src)))
$(eval $(call app,echo_client,client,$(platform_src) $(echo_src)))
$(eval $(call app,echo_server,server,$(platform_src) $(echo_src)))

.PHONY: all check check_packets check_stream check_select_sockets clean
all: $(executables)

packet_test_objects := $(patsubst %.cpp,$(obj_dir)/%.o,tests/packet_golden.cpp $(packet_src))
stream_test_sources := tests/packet_stream_tests.cpp $(packet_src) src/core/logging.cpp \
	src/io/packet_stream.cpp src/io/socket_state.cpp src/io/sequence_state.cpp src/platform/linux/socket_ops.cpp
stream_test_objects := $(patsubst %.cpp,$(obj_dir)/%.o,$(stream_test_sources))
all_objects += $(packet_test_objects) $(stream_test_objects)
packet_test := $(build_dir)/tests/packet_golden
stream_test := $(build_dir)/tests/packet_stream_tests

check: check_packets check_stream

ifeq ($(io),select)
select_socket_test_objects := $(patsubst %.cpp,$(obj_dir)/%.o,tests/select_socket_tests.cpp \
	src/core/logging.cpp src/io/socket_state.cpp src/io/sequence_state.cpp src/io/socket_connect.cpp \
	$(platform_src) $(io_src))
select_socket_test := $(build_dir)/tests/select_socket_tests
all_objects += $(select_socket_test_objects)
check: check_select_sockets

check_select_sockets: $(select_socket_test)
	$(select_socket_test)

$(select_socket_test): $(select_socket_test_objects)
	@mkdir -p $(@D)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@
endif

check_packets: $(packet_test)
	$(packet_test) $(test_args)

check_stream: $(stream_test)
	$(stream_test) $(test_args)

$(packet_test): $(packet_test_objects)
	@mkdir -p $(@D)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(stream_test): $(stream_test_objects)
	@mkdir -p $(@D)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(obj_dir)/%.o: $(repo_root)/%.cpp
	@mkdir -p $(@D)
	$(CXX) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

-include $(sort $(all_objects:.o=.d))

clean:
	$(RM) $(sort $(all_objects) $(all_objects:.o=.d)) $(executables) $(packet_test) $(stream_test) $(select_socket_test)
