#include "file.h"
#include "common.h"
extern int log_write;
bool File_basic::parse(const std::string &text)
{
    spdlog::info("File_basic Begin!");
    
    cJSON* root = cJSON_Parse(text.data());
   
    //logging   日志配置
    cJSON* Logging = cJSON_GetObjectItem(root,"logging");

    cJSON* logEnable = cJSON_GetObjectItem(Logging, "enable");
    cJSON* logMaxSize = cJSON_GetObjectItem(Logging, "maxSize");
    cJSON* logMaxRotated = cJSON_GetObjectItem(Logging, "maxRotated");
    cJSON* logLevel = cJSON_GetObjectItem(Logging, "level");
    cJSON* logwrite = cJSON_GetObjectItem(Logging, "write");
    
    basicData::comMap["log-enable"] = logEnable->valuestring;
   
    basicData::comMap["log-maxSize"] = logMaxSize->valuestring;
    
    basicData::comMap["log-maxRotated"] = logMaxRotated->valuestring;
   
    basicData::comMap["log-level"] = logLevel->valuestring;
    if(logwrite==NULL)
    {
        log_write=0;
    }else
    {
        log_write=atoi(logwrite->valuestring); 
    }

    //spring    sql数据库的URL和用户名，密码
    cJSON* Spring = cJSON_GetObjectItem(root,"spring");

    cJSON* spUrl = cJSON_GetObjectItem(Spring, "url");
    cJSON* spUsername = cJSON_GetObjectItem(Spring, "username");
    cJSON* spPassword = cJSON_GetObjectItem(Spring, "password");

    basicData::comMap["spring-url"] = spUrl->valuestring;
    basicData::comMap["spring-username"] = spUsername->valuestring;
    basicData::comMap["spring-password"] = spPassword->valuestring;
    
    //server    [可选] 监听的HTTP端口, 网页和接口调用都是这个端口
    cJSON* Server = cJSON_GetObjectItem(root,"server");

    cJSON* sePort = cJSON_GetObjectItem(Server, "port");

    basicData::comMap["server-port"] = sePort->valuestring;

    //cascade   级联上级平台信息
    cJSON* Cascade = cJSON_GetObjectItem(root,"cascade");

    cJSON* caProtocol = cJSON_GetObjectItem(Cascade, "protocol");
    cJSON* caAgreement = cJSON_GetObjectItem(Cascade, "agreement");
    cJSON* caIp = cJSON_GetObjectItem(Cascade, "ip");
    cJSON* caDomain = cJSON_GetObjectItem(Cascade, "domain");
    cJSON* caId = cJSON_GetObjectItem(Cascade, "id");
    cJSON* caPort = cJSON_GetObjectItem(Cascade, "port");
    cJSON* caPassword = cJSON_GetObjectItem(Cascade, "password");
    cJSON* caRegisterTimeInterval = cJSON_GetObjectItem(Cascade, "register-time-interval");
   
    //不填，默认级联用UDP协议
    if(caAgreement == NULL)
    {
        basicData::comMap["cascade-agreement"] = "UDP";
    }
    else
    {
        basicData::comMap["cascade-agreement"] = caAgreement->valuestring;
    }
    if(caProtocol != NULL)
    {
        basicData::comMap["cascade-protocol"] = caProtocol->valuestring;
        if(string(caProtocol->valuestring) == "B")
        {
            cJSON* caBId = cJSON_GetObjectItem(Cascade, "BID");
            if(caBId == NULL)
            {
                spdlog::error("BID Is NULL!");
                return false;
            }
            else
            {
                basicData::comMap["cascade-bid"] = caBId->valuestring;
            }
        }
    }
    else{
        basicData::comMap["cascade-protocol"] = "GB28181";
    }
    basicData::comMap["cascade-ip"] = caIp->valuestring;
    basicData::comMap["cascade-port"] = caPort->valuestring;
    basicData::comMap["cascade-domain"] = caDomain->valuestring;
    basicData::comMap["cascade-id"] = caId->valuestring;
     basicData::comMap["cascade-username"] = "admin";
    basicData::comMap["cascade-password"] = caPassword->valuestring;
    if(caRegisterTimeInterval != NULL)
    {
        basicData::comMap["cascade-register-time-interval"] = caRegisterTimeInterval->valuestring;
    }
    else
    {
        basicData::comMap["cascade-register-time-interval"] = "60";
    }
    
    //sip   GB28181相关配置
    cJSON* Sip = cJSON_GetObjectItem(root,"sip");

    cJSON* siAgreement = cJSON_GetObjectItem(Sip, "agreement");
    cJSON* siMonitorIp = cJSON_GetObjectItem(Sip, "monitor-ip");
    cJSON* siIp = cJSON_GetObjectItem(Sip, "ip");
    cJSON* siPort = cJSON_GetObjectItem(Sip, "port");
    cJSON* siDomain = cJSON_GetObjectItem(Sip, "domain");
    cJSON* siId = cJSON_GetObjectItem(Sip, "id");
    cJSON* siPassword = cJSON_GetObjectItem(Sip, "password");
    cJSON* siKeepAliveTimeOut = cJSON_GetObjectItem(Sip, "keepalive-timeout");
    cJSON* siPtzSpeed = cJSON_GetObjectItem(Sip, "ptz-speed");
    cJSON* siKeepallToOnLine = cJSON_GetObjectItem(Sip, "keepalliveToOnline");
    cJSON* siAlarm = cJSON_GetObjectItem(Sip, "alarm");

    if(siAgreement != NULL)
    {
        basicData::comMap["sip-agreement"] = siAgreement->valuestring;
    }
    else
    {
        basicData::comMap["sip-agreement"] = "UDP";
    }
    basicData::comMap["sip-monitor-ip"] = siMonitorIp->valuestring;
    basicData::comMap["sip-ip"] = siIp->valuestring;
    basicData::comMap["sip-port"] = siPort->valuestring;
    basicData::comMap["sip-domain"] = siDomain->valuestring;
    basicData::comMap["sip-id"] = siId->valuestring;
    basicData::comMap["sip-password"] = siPassword->valuestring;
    basicData::comMap["sip-keepalive-timeout"] = siKeepAliveTimeOut->valuestring;
    basicData::comMap["sip-ptz-speed"] = siPtzSpeed->valuestring;
    basicData::comMap["sip-keepalliveToOnline"] = siKeepallToOnLine->valuestring;
    basicData::comMap["sip-alarm"] = siAlarm->valuestring;

    //zlm zlmediakit服务器相关配置
    cJSON* Zlm = cJSON_GetObjectItem(root,"zlm");

    cJSON* zlId = cJSON_GetObjectItem(Zlm, "id");
    cJSON* zlIp = cJSON_GetObjectItem(Zlm, "ip");
    cJSON* zlHttpPort = cJSON_GetObjectItem(Zlm, "http-port");
    cJSON* zlSecret = cJSON_GetObjectItem(Zlm, "secret");
    cJSON* zlRtpEnable = cJSON_GetObjectItem(Zlm, "rtp-enable");
    cJSON* zlRtpPortRange = cJSON_GetObjectItem(Zlm, "rtp-port-range");
    cJSON* zlRtpSendPortRange = cJSON_GetObjectItem(Zlm, "rtp-send-port-range");
    cJSON* zlRecordAssistPort = cJSON_GetObjectItem(Zlm, "record-assist-port");

    basicData::comMap["zlm-id"] = zlId->valuestring;
    basicData::comMap["zlm-ip"] = zlIp->valuestring;
    basicData::comMap["zlm-http-port"] = zlHttpPort->valuestring;
    basicData::comMap["zlm-secret"] = zlSecret->valuestring;
    basicData::comMap["zlm-rtp-enable"] = zlRtpEnable->valuestring;
    basicData::comMap["zlm-rtp-port-range"] = zlRtpPortRange->valuestring;
    basicData::comMap["zlm-rtp-send-port-range"] = zlRtpSendPortRange->valuestring;
    basicData::comMap["zlm-record-assist-port"] = zlRecordAssistPort->valuestring;

    return true;
}