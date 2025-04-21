#ifndef __FILE__H__
#define __FILE__H__

#include <map>
#include <string>
#include <fstream>


#include "spdlog/spdlog.h"
#include "spdlog/sinks/stdout_color_sinks.h"
#include "spdlog/sinks/basic_file_sink.h"
#include "spdlog/sinks/rotating_file_sink.h"
#include "common.h"

extern "C"
{
#include "cJSON.h"
}

class File_basic {
public:
    
    bool parse(const std::string &text);

    bool parseFile(void){
        std::ifstream in(basicData::configFilePath, std::ios::in | std::ios::binary | std::ios::ate);
        if (!in.good()) {
            throw std::invalid_argument("Invalid ini file: " + basicData::configFilePath);
        }
        auto size = in.tellg();
        in.seekg(0, std::ios::beg);
        std::string buf;
        buf.resize(size);
        in.read((char *) buf.data(), size);
        return parse(buf);
    }

private:
    
};

#endif
