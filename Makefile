#CFLAGS = -g -m64 -std=c++17 -march=native
CFLAGS = -g -m64 -std=c++17 -O2 -march=native
#CFLAGS = -g -m64 -std=c++11 -O2 -march=native
#CFLAGS = -g -m64 -std=c++11 -march=native
target_lfrp_tunnel = ./bin/lfrp_tunnel
target_lfrp_client = ./bin/lfrp_client
target_lfrp_server = ./bin/lfrp_server
target_echo_client = ./bin/echo_client
target_echo_server = ./bin/echo_server
TARGETDIR = ./bin
INCLUDE = -I /usr/include/
dirlib = -L /usr/lib/
lib = -lpthread

src = $(wildcard *.cpp)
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
	@mkdir -p $(TARGETDIR)
	g++ -DIN_LFRP_TUN $(CFLAGS) $(objs) $(objs_lfrp_tunnel) $(dirlib) $(lib) -o $(target_lfrp_tunnel) $(INCLUDE)
	
$(target_lfrp_client) : $(objs) $(objs_lfrp_client)
	@mkdir -p $(TARGETDIR)
	g++ -DIN_LFRP_CLI $(CFLAGS) $(objs) $(objs_lfrp_client) $(dirlib) $(lib) -o $(target_lfrp_client) $(INCLUDE)
	
$(target_lfrp_server) : $(objs) $(objs_lfrp_server)
	@mkdir -p $(TARGETDIR)
	g++ -DIN_LFRP_SVR $(CFLAGS) $(objs) $(objs_lfrp_server) $(dirlib) $(lib) -o $(target_lfrp_server) $(INCLUDE)
	
$(target_echo_client) : $(objs_echo_client)
	@mkdir -p $(TARGETDIR)
	g++ $(CFLAGS) $(objs) $(objs_echo_client) $(dirlib) $(lib) -o $(target_echo_client) $(INCLUDE)
	
$(target_echo_server) : $(objs_echo_server)
	@mkdir -p $(TARGETDIR)
	g++ $(CFLAGS) $(objs) $(objs_echo_server) $(dirlib) $(lib) -o $(target_echo_server) $(INCLUDE)

%.o: %.cpp
	g++ $(CFLAGS) $(INCLUDE) $(lib) $(dirlib) -c $< -o $@ 

.PHONY:clean
clean:
	rm -f $(objs) $(target_lfrp_tunnel) $(objs_lfrp_tunnel) $(target_lfrp_client) $(objs_lfrp_client) $(target_lfrp_server) $(objs_lfrp_server) $(target_echo_client) $(objs_echo_client) $(target_echo_server) $(objs_echo_server)