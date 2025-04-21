#include <iostream>
#include "sql.h"

sql::sql()
{
    int ret = sqlite3_open("bSS.db",&basicData::ppdb);
    if(ret != SQLITE_OK)
    {
        spdlog::error("Open Sqlite Failed : {}",sqlite3_errmsg(basicData::ppdb));
    }
    
    char * errmsg;
/*
    //btogb为B接口转为GB接口ID的对应表
    string cmd = "create table if not exists btogbdevid(bid text, deviceid text);";
    ret = sqlite3_exec(basicData::ppdb, cmd.c_str(), NULL, NULL, &errmsg);
    if(ret != SQLITE_OK)
    {
        spdlog::error("create table failed : {} -- {}", errmsg, sqlite3_errmsg(basicData::ppdb));
    }
    cmd.clear();

    cmd = "create table if not exists btogbchanid(bchannelId text, gbchannelId text, bparentId text, gbparentId text);";
    ret = sqlite3_exec(basicData::ppdb, cmd.c_str(), NULL, NULL, &errmsg);
    if(ret != SQLITE_OK)
    {
        spdlog::error("create table failed : {} -- {}", errmsg, sqlite3_errmsg(basicData::ppdb));
    }
    cmd.clear();
*/
    //deviceid为GB的id，用于向上级级联和接收下级注册，bid为B接口ID，仅用于上级为B接口协议时向上级级联
    string cmd = "create table if not exists device(deviceid text, name text, \
    manufacturer text, model text, firmware text, transport text, streamMode text, \
    online boolean, registerTime text, keepaliveTime text, ip text, createTime text,\
    updateTime text, port integer, expires integer, subscribeCycleForCatalog text, \
    hostAddress text, charset text, subscribeCycleForMobilePosition text,\
    mobilePositionSubmissionInterval text, subscribeCycleForAlarm text, ssrcCheck boolean,\
    geoCoordSys text, treeType text);";
    ret = sqlite3_exec(basicData::ppdb, cmd.c_str(), NULL, NULL, &errmsg);
    if(ret != SQLITE_OK)
    {
        spdlog::error("create table failed : {} -- {}", errmsg, sqlite3_errmsg(basicData::ppdb));
    }
    cmd.clear();
    //channelID为通道ID
    cmd = "create table if not exists device_channel(channelId text, name text, \
    manufacturer text, model text, owner text, civilCode text, block text, address text,\
    parentId text, safetyWay text, registerWay text, certNum text,certifiable text, \
    errCode integer, endTime text, secrecy text, ipAddress text, port text, password text,\
    PTZType text, status text, longitude text, streamId text, deviceId text, parental text, \
    hasAudio text, createTime text, updateTime text, subCount text,longitudeGcj02 text, \
    latitudeGcj02 text, longitudeWgs84 text, latitudeWgs84 text, businessGroupId text,gpsTime text);";
    ret = sqlite3_exec(basicData::ppdb, cmd.c_str(), NULL, NULL, &errmsg);
    if(ret != SQLITE_OK)
    {
        spdlog::error("create table failed : {} -- {}", errmsg, sqlite3_errmsg(basicData::ppdb));
    }

}

int sql::queryEquTimeout(void * sql, int column, char** value, char ** name)
{
    string id, time;
    for(int i = 0; i < column; i++)
    {
        if(name[i] == NULL)
        {
            continue;
        }
        if(string(name[i]) == "deviceid")
        {
            id = value[i];
        }
        else if(string(name[i]) == "keepaliveTime")
        {
            time = value[i];
        }
    }
    spdlog::debug("GET id : {} ,keepaliveTime : {}",id, time);
    return 0;
}

bool sql::execSqlData(string cmd, sqlite3_callback xCallback, void* pArg)
{
    char *errmsg;
    int ret = sqlite3_exec(basicData::ppdb, cmd.c_str(), xCallback, pArg, &errmsg);//每查询一行，调用执行一次回调函数
    if(ret != SQLITE_OK)
    {
        spdlog::error("Sqlite3 Cmd Execute failed; cmd : {}, errmsg : {}", cmd, errmsg);
        return false;
    }
    return true;
}

bool sql::changeSqlData(string cmd)
{
    char *errmsg;
    int ret = sqlite3_exec(basicData::ppdb, cmd.c_str(), NULL, NULL, &errmsg);
    if(ret != SQLITE_OK)
    {
        spdlog::error("Sqlite3 Cmd Execute failed; cmd : {}, errmsg : {}", cmd, errmsg);
        return false;
    }
    return true;
}

char** sql::querySqlData(string cmd, int* row, int* column)
{
    char **pazResult;
    char *errmsg;
    int ret = sqlite3_get_table(basicData::ppdb, cmd.c_str(), &pazResult, row, column, &errmsg);
    if(ret != SQLITE_OK)
    {
        spdlog::error("Query Sql Data Failed; errmsg : {}", errmsg);
        return NULL;
    }
    return pazResult;
}