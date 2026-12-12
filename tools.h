#ifndef I2PBOX_TOOLS_H
#define I2PBOX_TOOLS_H

int tool_vain(int argc, char *argv[]);
int tool_keygen(int argc, char *argv[]);
int tool_keyinfo(int argc, char *argv[]);
int tool_famtool(int argc, char *argv[]);
int tool_routerinfo(int argc, char *argv[]);
int tool_regaddr(int argc, char *argv[]);
int tool_regaddr_3ld(int argc, char *argv[]);
int tool_i2pbase64(int argc, char *argv[]);
int tool_offlinekeys(int argc, char *argv[]);
int tool_b33offlinekeys(int argc, char *argv[]);
int tool_b33address(int argc, char *argv[]);
int tool_regaddralias(int argc, char *argv[]);
int tool_x25519(int argc, char *argv[]);
int tool_verifyhost(int argc, char *argv[]);
int tool_autoconf_i2pd(int argc, char *argv[]);
int tool_ctl(int argc, char *argv[]);

#endif
