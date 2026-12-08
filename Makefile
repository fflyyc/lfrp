#CFLAGS = -g -m64 -std=c++17 -march=native
CFLAGS = -g -m64 -std=c++17 -O2 -march=native
#CFLAGS = -g -m64 -std=c++11 -O2 -march=native
#CFLAGS = -g -m64 -std=c++11 -march=native
target_lfrp_tunnel = ./bin/lfrp_tunnel
target_lfrp_client = ./bin/lfrp_client
target_lfrp_server = ./bin/lfrp_server
target_echo_client = ./bin/echo_client
target_echo_server = ./bin/echo_server
target_dir = ./bin
include_flags = -Isrc -Isrc/platform/linux -I /usr/include/
library_dir_flags = -L /usr/lib/
library_flags = -lpthread

platform_src = src/platform/linux/socket_ops.cpp src/io/select/select_linux.cpp
src = $(wildcard *.cpp) $(platform_src)
objs = $(patsubst %.cpp,%.o,$(src))

src_lfrp_tunnel = $(wildcard ./lfrp_tunnel/*.cpp)
objs_lfrp_tunnel = $(patsubst %.cpp,%.o,$(src_lfrp_tunnel))

src_lfrp_client = $(wildcard ./lfrp_client/*.cpp)
objs_lfrp_client = $(patsubst %.cpp,%.o,$(src_lfrp_client))

src_lfrp_server = $(wildcard ./lfrp_server/*.cpp)
objs_lfrp_server = $(patsubst %.cpp,%.o,$(src_lfrp_server))

src_echo_client = $(wildcard ./echo_client/*.cpp)
objs_echo_client = $(patsubst %.cpp,%.o,$(src_echo_client))

src_echo_server = $(wildcard ./echo_server/*.cpp)
objs_echo_server = $(patsubst %.cpp,%.o,$(src_echo_server))

all : $(target_lfrp_tunnel) $(target_lfrp_client) $(target_lfrp_server) $(target_echo_client) $(target_echo_server)

#bin:
#	mkdir -p ./bin

$(target_lfrp_tunnel) : $(objs) $(objs_lfrp_tunnel)
	@mkdir -p $(target_dir)
	g++ -Dlfrp_build_tunnel $(CFLAGS) $(objs) $(objs_lfrp_tunnel) $(library_dir_flags) $(library_flags) -o $(target_lfrp_tunnel) $(include_flags)
	
$(target_lfrp_client) : $(objs) $(objs_lfrp_client)
	@mkdir -p $(target_dir)
	g++ -Dlfrp_build_client $(CFLAGS) $(objs) $(objs_lfrp_client) $(library_dir_flags) $(library_flags) -o $(target_lfrp_client) $(include_flags)
	
$(target_lfrp_server) : $(objs) $(objs_lfrp_server)
	@mkdir -p $(target_dir)
	g++ -Dlfrp_build_server $(CFLAGS) $(objs) $(objs_lfrp_server) $(library_dir_flags) $(library_flags) -o $(target_lfrp_server) $(include_flags)
	
$(target_echo_client) : $(objs_echo_client)
	@mkdir -p $(target_dir)
	g++ $(CFLAGS) $(objs) $(objs_echo_client) $(library_dir_flags) $(library_flags) -o $(target_echo_client) $(include_flags)
	
$(target_echo_server) : $(objs_echo_server)
	@mkdir -p $(target_dir)
	g++ $(CFLAGS) $(objs) $(objs_echo_server) $(library_dir_flags) $(library_flags) -o $(target_echo_server) $(include_flags)

%.o: %.cpp
	g++ $(CFLAGS) $(include_flags) $(library_flags) $(library_dir_flags) -c $< -o $@

.PHONY:clean
clean:
	rm -f $(objs) $(target_lfrp_tunnel) $(objs_lfrp_tunnel) $(target_lfrp_client) $(objs_lfrp_client) $(target_lfrp_server) $(objs_lfrp_server) $(target_echo_client) $(objs_echo_client) $(target_echo_server) $(objs_echo_server)