#include "common.h"

string basicData::configFilePath = "/data/app/SCGBServer/configFile/config.json";
map<string, string> basicData::comMap;
sqlite3* basicData::ppdb;  //数据库句柄，全局使用
int basicData::maxCamera = 4;