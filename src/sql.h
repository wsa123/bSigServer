#ifndef __SQL_H__
#define __SQL_H__
#include <iostream>

#include "spdlog/spdlog.h"
#include "common.h"
#include "sqlite3.h"

using namespace std;

class sql{
public:
    sql();
    //修改数据库数据，cmd参数为sqlite3的命令行字符串
    bool changeSqlData(string cmd);
    //查询数据库内容,row为查询到的行数，column为查询到的列数
    char** querySqlData(string cmd, int* row, int* column);
    //调用 sqlite3_exec 函数，传入回调函数指针xCallback执行回调函数，传出回调函数第一个参数pArg
    bool execSqlData(string cmd, sqlite3_callback xCallback, void* pArg);
    //回调函数，定时查询设备是否超时
    int queryEquTimeout(void * sqlCmd, int column, char** value, char ** name);

};

#endif