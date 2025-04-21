#ifndef __COMMON_H__
#define __COMMON_H__

#include <iostream>
#include <map>
#include "sqlite3.h"

using namespace std;

//配置文件默认路径
//#define PROFILEFILEPATH "./config.ini"
//std::string profilePath("./config.ini");

class basicData
{
public:
    static string configFilePath;
    static map<string, string>  comMap; //记录配置文件
    static sqlite3* ppdb;  //数据库句柄，全局使用
    static int maxCamera;   //最多支持接入摄像头数量
};

#endif