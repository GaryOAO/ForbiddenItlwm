#!/usr/bin/python
# -*- coding: utf-8 -*-
# zlib_compress_fw.py
#
#  Created by qcwap on 2020/9/3.
#  Copyright © 2020 钟先耀. All rights reserved.

import argparse
import zlib
import os
import struct
import sys

copyright = '''
//  itlwm
//
//  Copyright © 2020 钟先耀. All rights reserved.
#include "FwData.h"
'''

def compress(data):
    return zlib.compress(data, 9)
    
def format_file_name(file_name):
    return file_name.replace(".", "_").replace("-", "_")

def write_single_file(target_file, path, file):
    src_file = open(path, "rb")
    src_data = src_file.read()
    src_data = compress(src_data)
    src_len = len(src_data)
    
    fw_var_name = format_file_name(file)
    target_file.write("\nconst unsigned char ")
    target_file.write(fw_var_name)
    target_file.write("[] = {")
    index = 0;
    block = []
    while True:
        if index + 16 >= src_len:
            block = src_data[index:]
        else:
            block = src_data[index:index + 16]
        index += 16;
        if len(block) < 16:
            if len(block):
                for b in block:
                    if type(b) is str:
                        b = ord(b)
                    target_file.write("0x{:02X}, ".format(b))
                target_file.write("\n")
            break
        target_file.write("0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}, "
                "0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}, "
                "0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X}, "
                "0x{:02X}, 0x{:02X}, 0x{:02X}, 0x{:02X},\n"
                .format(*struct.unpack("BBBBBBBBBBBBBBBB", block)))
    target_file.write("};\n")
    target_file.write("const long int ")
    target_file.write(fw_var_name)
    target_file.write("_size = sizeof(")
    target_file.write(fw_var_name)
    target_file.write(");\n")
    src_file.close()
    
    
def should_include(file_name, fw_profile):
    if fw_profile == "iwx77-only" and file_name.startswith("iwlwifi-") and file_name.endswith("-68.ucode"):
        return False
    return True

def process_files(target_file, dir, fw_profile="all"):
    if not os.path.exists(target_file):
        parent = os.path.dirname(target_file)
        if parent and not os.path.exists(parent):
            os.makedirs(parent)
    target_file_handle = open(target_file, "w")
    target_file_handle.write("// fw-profile: {}\n".format(fw_profile))
    target_file_handle.write(copyright)
    included = []
    for root, dirs, files in os.walk(dir):
        for file in sorted(files):
            if not should_include(file, fw_profile):
                continue
            path = os.path.join(root, file)
            write_single_file(target_file_handle, path, file)
            included.append(file)
        break

    target_file_handle.write("\n")
    target_file_handle.write("const struct FwDesc fwList[] = {")

    for file in included:
        target_file_handle.write('{IWL_FW("')
        target_file_handle.write(file)
        target_file_handle.write('", ')
        fw_var_name = format_file_name(file)
        target_file_handle.write(fw_var_name)
        target_file_handle.write(", ")
        target_file_handle.write(fw_var_name)
        target_file_handle.write("_size)},\n")

    target_file_handle.write("};\n")
    target_file_handle.write("const int fwNumber = ")
    target_file_handle.write(str(len(included)))
    target_file_handle.write(";\n")

    target_file_handle.close()

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument("target_file")
    parser.add_argument("fw_dir")
    parser.add_argument("--fw-profile", choices=["all", "iwx77-only"], default="all")
    args = parser.parse_args()
    process_files(args.target_file, args.fw_dir, args.fw_profile)
