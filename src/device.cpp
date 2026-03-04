#include "device.h"
#include "spdlog/spdlog.h"
#include "gb28181_header_maker.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <string>
#include <sstream>
#include <thread>
#include <tuple>
#include <iostream>
#include <eXosip2/eXosip.h>
#include <osipparser2/osip_message.h>
#include <osipparser2/osip_parser.h>
#include "Log.h"
extern "C"
{
#include "HTTPDigest.h"
}
int log_write=0;
static int SN_MAX = 99999999;
static int sn;

static int get_sn()
{
    if (sn >= SN_MAX)
    {
        sn = 0;
    }
    sn++;
    return sn;
}

// 获取系统时间
void GetCurrentTime(char *pTime)
{
    char tmp[32], ms[8];
    struct timeval tv;
    struct tm *now;

    gettimeofday(&tv, NULL);

    now = localtime(&tv.tv_sec);

    strftime(tmp, sizeof(tmp), "%Y-%m-%dT%H:%M:%S", now);
    snprintf(ms, 32, ".%03ld", tv.tv_usec / 1000);
    strncat(tmp, ms, strlen(ms));
    strncat(tmp, "+0800", strlen("+0800"));

    if (pTime)
    {
        strcpy(pTime, tmp);
    }

    return;
}

void Device::start()
{
    if (log_write)
    {
        spdlog::info("bSS Start begin.");
    }

    sip_context = eXosip_malloc();

    if (OSIP_SUCCESS != eXosip_init(sip_context))
    {
        if (log_write)
        {
            spdlog::error("sip init failed.");
        }

        return;
    }

    string agreement = basicData::comMap["cascade-agreement"];
    string cascadeIP = basicData::comMap["cascade-ip"];
    string port = basicData::comMap["cascade-port"];
    string local_port = basicData::comMap["sip-port"];
    if (log_write)
    {
        spdlog::info("{}:{}:{}:{}", agreement, cascadeIP, port, local_port);
    }
    if (agreement == "UDP")
    {
        if (log_write)
        {
            spdlog::info("UDP !");
        }
        if (OSIP_SUCCESS != eXosip_listen_addr(sip_context, IPPROTO_UDP, /*cascadeIP.c_str()*/ nullptr, /*stoi(local_port)*/ stoi(port), AF_INET, 0))
        {
            if (log_write)
            {
                spdlog::error("sip listen failed(UDP). cascadeIP : {}, cascadePort : {}", cascadeIP, port);
            }

            eXosip_quit(sip_context);
            sip_context = nullptr;
            return;
        }
    }
    else if (agreement == "TCP")
    {
        if (log_write)
        {
            spdlog::info("TCP !");
        }

        if (OSIP_SUCCESS != eXosip_listen_addr(sip_context, IPPROTO_TCP, /*cascadeIP.c_str()*/ nullptr, /*stoi(local_port)*/ stoi(port), AF_INET, 0))
        {
            if (log_write)
            {
                spdlog::error("sip listen failed(TCP). cascadeIP : {}, cascadePort : {}", cascadeIP, port);
            }

            eXosip_quit(sip_context);
            sip_context = nullptr;
            return;
        }
    }
    else
    {
        if (log_write)
        {
            spdlog::error("sip listen failed , return.");
        }

        return;
    }

    // local ip & port
    eXosip_guess_localip(sip_context, AF_INET, (char *)local_ip.data(), local_ip.length());
    
//   ostringstream from_url;
//     ostringstream contact;
//     ostringstream to_url;
// #ifdef XINTONG
//     // from_url << "sip:" << basicData::comMap["cascade-id"] << "@" << local_ip/*basicData::comMap["sip-ip"]*/ << ":" << local_port/*basicData::comMap["sip-port"]*/;
//     // to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
//     from_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-domain"];
//     to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-domain"];
//     contact << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
// #else
//     from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-monitor-ip"] << ":" << basicData::comMap["sip-port"];
//     to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
//     contact << from_url.str();
// #endif

//     // clear auth
//     eXosip_clear_authentication_info(sip_context);
//     if (log_write)
//     {
//         spdlog::info("cascade-register-time-interval : {}", basicData::comMap["cascade-register-time-interval"]);
//     }

//     osip_message_t *register_message = nullptr;

//     int register_id = eXosip_register_build_initial_register(sip_context, from_url.str().c_str(), to_url.str().c_str(),
//                                                              contact.str().c_str(), stoi(basicData::comMap["cascade-register-time-interval"]), &register_message);
//     if (nullptr == register_message)
//     {
//         if (log_write)
//         {
//             spdlog::error("eXosip_register_build_initial_register failed");
//         }
//         return;
//     }

//     invite_answer_msg = nullptr;
     
//     eXosip_lock(sip_context);
//     eXosip_register_send_register(sip_context, register_id, register_message);
//     eXosip_unlock(sip_context);
//     spdlog::info("Send Register Message!");
    /***********************************定时注册******************************** */
    

    std::thread register_task_thread(&Device::register_task, this);
    register_task_thread.detach();
    /******************************************************************* */
    thread heartbeat_task_thread(&Device::heartbeat_task, this);
    heartbeat_task_thread.detach();

    sipHead = nullptr;
    is_running = true;
    if (log_write)
    {
        spdlog::info("bSS Start Success.");
    }
    process_request();
}

void Device::response_register_401unauthorized(shared_ptr<eXosip_event_t> evtp)
{

    char *dest = nullptr;
    osip_message_t *reg = nullptr;
    osip_www_authenticate_t *header = nullptr;

    osip_www_authenticate_init(&header);
    osip_www_authenticate_set_auth_type(header, osip_strdup("Digest"));
    osip_www_authenticate_set_realm(header, osip_enquote(basicData::comMap["sip-domain"].c_str()));
    osip_www_authenticate_set_nonce(header, osip_enquote(basicData::comMap["sip-id"].c_str())); // device_num不对
    osip_www_authenticate_to_str(header, &dest);
    int ret = eXosip_message_build_answer(sip_context, evtp->tid, 401, &reg);
    if (ret == 0 && reg != nullptr)
    {
        osip_message_set_www_authenticate(reg, dest);
        osip_message_set_content_type(reg, "Application/MANSCDP+xml");
        eXosip_lock(sip_context);
        eXosip_message_send_answer(sip_context, evtp->tid, 401, reg);
        eXosip_unlock(sip_context);
        if (log_write)
        {
            spdlog::info("response_register_401unauthorized success");
        }
    }
    else
    {
        if (log_write)
        {
            spdlog::info("response_register_401unauthorized error");
        }
    }
    osip_www_authenticate_free(header);
    osip_free(dest);
}

void Device::response_message_answer(shared_ptr<eXosip_event_t> evtp, int code)
{

    int returnCode = 0;
    osip_message_t *pRegister = nullptr;
    returnCode = eXosip_message_build_answer(sip_context, evtp->tid, code, &pRegister);
    bool bRegister = false;
    if (pRegister)
    {
        bRegister = true;
    }
    if (returnCode == 0 && bRegister)
    {
        eXosip_lock(sip_context);
        eXosip_message_send_answer(sip_context, evtp->tid, code, pRegister);
        eXosip_unlock(sip_context);
    }
    else
    {
        if (log_write)
        {
            spdlog::info("code={}", code);
            spdlog::info("returnCode={}", returnCode);
            spdlog::info("bRegister={}", bRegister);
        }
    }
}

// 十进制整数转十六进制字符串
string Device::decimal_to_hex(long long decimal)
{
    string hex = "";
    while (decimal > 0)
    {
        int remainder = decimal % 16;
        if (remainder < 10)
            hex = (char)(remainder + '0') + hex;
        else
            hex = (char)(remainder + 'A' - 10) + hex;
        decimal /= 16;
    }
    return hex;
}

// 十六进制字符串转十进制整数
long long Device::HexToDecimal(string hex)
{
    long long decimal = 0;
    for (int i = 0; i < hex.size(); i++)
    {
        char c = hex[i];
        if (c >= '0' && c <= '9')
            decimal = decimal * 16 + (c - '0');
        else
            decimal = decimal * 16 + (c - 'A' + 10);
    }
    return decimal;
}

int Device::video_invite_answer(const char *device, const char *userIp, int userPort, shared_ptr<eXosip_event_t> evtp)
{
    if (log_write)
    {
        spdlog::info("video INVITE");
    }

    if (invite_answer_msg != nullptr)
    {
        // 向级联平台回复200OK
        int call_id = eXosip_call_send_answer(sip_context, tran_id, 200, invite_answer_msg);

        char *s;
        size_t len;
        osip_message_to_str(invite_answer_msg, &s, &len);
        if (log_write)
        {
            spdlog::info("200OK Send Begin : {}", s);
        }
        if (call_id == OSIP_SUCCESS)
        {
            if (log_write)
            {
                spdlog::info("video_invite_answer success: call_id={}, dialog_id={}", call_id, dialog_id);
            }
            auto sdp_msg = eXosip_get_remote_sdp(sip_context, dialog_id);
            if (!sdp_msg)
            {
                if (log_write)
                {
                    spdlog::error("Get Sip Remote Sdp failed!");
                }
                return 0;
            }
            auto video_sdp = eXosip_get_video_media(sdp_msg);
            if (!video_sdp)
            {
                if (log_write)
                {
                    spdlog::error("eXosip_get_video_media failed");
                }
                return 0;
            }
            else
            {
                int count = 0;
#define sdpCheck(sdpData)                     \
    spdlog::debug("Count : {}", count++);     \
    if (sdpData)                              \
    {                                         \
        spdlog::debug(" data : {}", sdpData); \
    }
                spdlog::debug("VIDEO SDP MSG Print"); // m=video 30088 RTP/AVP 96 97 98 99
                sdpCheck(video_sdp->m_media)          // video
                    sdpCheck(video_sdp->m_port)       // 30088
                    sdpCheck(video_sdp->m_number_of_port)
                        sdpCheck(video_sdp->m_proto) // RTP/AVP
                    sdpCheck(video_sdp->i_info)
            }

            string ssrc = message_invite_get_ssrc(evtp);
            string ssrcHex;
            if (ssrc == "")
            {
                ssrc = "0100000001";
                ssrcHex = decimal_to_hex(atoll(ssrc.c_str()));
            }
            else
            {
                ssrcHex = decimal_to_hex(atoll(ssrc.c_str()));
            }

            string httpStr = "http://127.0.0.1:18082/index/api/startSendRtp?secret=035c73f7bb6b4889a715d9eb2d1925cc&vhost=__defaultVhost__&app=rtp&stream="; // test&ssrc=06F5E666&dst_url=";
            // string httpStr = "http://192.168.2.103:18082/index/api/startSendRtp?secret=035c73f7bb6b4889a715d9eb2d1925cc&vhost=__defaultVhost__&app=rtp&stream=";
            httpStr.append(ssrcHex).append("&ssrc="); // 100000001&dst_url=");
            httpStr.append(ssrc).append("&dst_url=");
            httpStr.append(basicData::comMap["cascade-ip"]).append("&dst_port=");
            httpStr.append(video_sdp->m_port);
            if (string(video_sdp->m_proto) == "RTP/AVP")
            {
                httpStr.append("&is_udp=1");
            }
            else
            {
                httpStr.append("&is_udp=0");
            }

            sleep(3);
            curl_easy_setopt(curl, CURLOPT_URL, httpStr.c_str());
            res = curl_easy_perform(curl); // ???
            if (CURLE_OK == res)
            {
                char *ct;
                /* ask for the content-type */
                res = curl_easy_getinfo(curl, CURLINFO_CONTENT_TYPE, &ct);

                if ((CURLE_OK == res) && ct)
                {
                    if (log_write)
                    {
                    spdlog::info("received Content-Type: {}\n", ct);
                    }
                }
                if (log_write)
                {
                spdlog::info("Http Url Send Ok! {}", httpStr);
                }
            }
            else
            {
                if (log_write)
                {
                spdlog::error("Http Url Send Failed! : {}:{}", res, httpStr);
                }
            }
        }
        else
        {
            if (log_write)
            {
            spdlog::error("video_invite_answer error: call_id={}", call_id);
            }
        }
    }

    return 0;
}

int Device::request_invite_playback(shared_ptr<eXosip_event_t> evtp, const char *device, const char *channelId, const char *userIp, int userPort)
{
    if (log_write)
    {
    spdlog::debug("Request PlayBack!");
    }
    char session_exp[1024] = {0};
    char from[1024] = {0};
    char to[1024] = {0};
    char contact[1024] = {0};
    char head[1024] = {0};
    char subject[128] = {0};

    string t = message_invite_get_line(evtp, "t=");
    string u = message_invite_get_line(evtp, "u=");
    string y = message_invite_get_ssrc(evtp);

    ostringstream ssrc;
    ssrc << "1" << string(device).substr(3, 5) << y.substr(6, y.length() - 1);
    if (log_write)
    {
    spdlog::debug("PlayBack SSRC : {} ", ssrc.str());
    }

    osip_message_t *inv_msg = nullptr;
    sprintf(to, "sip:%s@%s:%d", device, userIp, userPort);
    sprintf(from, "sip:%s@%s", basicData::comMap["sip-id"].c_str(), basicData::comMap["sip-domain"].c_str());
    //    sprintf(contact, "sip:%s@%s:%d", basicData::comMap["sip-id"].c_str(),basicData::comMap["sip-ip"].c_str(), stoi(basicData::comMap["sip-port"]));
    snprintf(subject, 128, "%s:%s,%s:0", device, y.c_str(), basicData::comMap["sip-ip"].c_str());
    int ret = eXosip_call_build_initial_invite(sip_context, &inv_msg, to, from, nullptr, subject);
    if (ret)
    {
        if (log_write)
        {
        spdlog::error("eXosip_call_build_initial_invite error: {} {} ret:{}", from, to, ret);
        }
        return -1;
    }

    /*海康回复400 Bad Request，是因为SDP的顺序不对，按照v= o= s= u= c= t= m= a=recvonly a= 的顺序填充*/
    ostringstream sdp;
    sdp << "v=0\r\n"
        << "o=" << channelId << " 0 0 IN IP4 " << basicData::comMap["sip-ip"] << "\r\n";
    sdp << "s=Playback\r\n"
        << "u=" << channelId << ":3" << "\r\n"
        << "c=IN IP4 " << basicData::comMap["sip-ip"] << "\r\n";
    sdp << "t=" << t << "\r\n"
        << "m=video " << RTPPORT << " RTP/AVP 96 97 98\r\n";
    sdp << "a=recvonly\r\n"
        << "a=rtpmap:96 PS/90000\r\n"
        << "a=rtpmap:97 MPEG4/90000\r\n"
        << "a=rtpmap:98 H264/90000\r\n";
    //    sdp << "y=" << ssrc.str() << "\r\n";
    sdp << "y=" << y << "\r\n";
    osip_message_set_body(inv_msg, sdp.str().c_str(), sdp.str().length());

    osip_message_set_content_type(inv_msg, "application/sdp");

    int call_id = eXosip_call_send_initial_invite(sip_context, inv_msg);

    if (call_id > 0)
    {
        if (log_write)
        {
        spdlog::info("eXosip_call_send_initial_invite success: call_id={}", call_id);
        }
    }
    else
    {
        if (log_write)
        {
        spdlog::error("eXosip_call_send_initial_invite error: call_id={}", call_id);
        }
    }
    return ret;
}

int Device::request_invite(const char *device, const char *userIp, int userPort, string ssrc)
{ // 对下端设备进行拉流请求
    if (log_write)
    {
    spdlog::info("INVITE");
    }
    char session_exp[1024] = {0};
    char from[1024] = {0};
    char to[1024] = {0};
    char contact[1024] = {0};
    char head[1024] = {0};
    char subject[128] = {0};

    osip_message_t *inv_msg = nullptr;

    sprintf(to, "sip:%s@%s:%d", device, userIp, userPort);
    sprintf(from, "sip:%s@%s", basicData::comMap["sip-id"].c_str(), basicData::comMap["sip-domain"].c_str());

    snprintf(subject, 128, "%s:0,%s:0", device, basicData::comMap["sip-ip"].c_str());
    int ret = eXosip_call_build_initial_invite(sip_context, &inv_msg, to, from, nullptr, subject);
    if (ret)
    {
        if (log_write)
        {
        spdlog::error("eXosip_call_build_initial_invite error: {} {} ret:{}", from, to, ret);
        }
        return -1;
    }

    char sdp[2048] = {0};
    snprintf(sdp, 2048,
             "v=0\r\n"
             "o=%s 0 0 IN IP4 %s\r\n"
             "s=Play\r\n"
             "c=IN IP4 %s\r\n"
             "t=0 0\r\n"
             "m=video %d RTP/AVP 96 97 98\r\n"
             "a=rtpmap:96 PS/90000\r\n"
             "a=rtpmap:97 MPEG4/90000\r\n"
             "a=rtpmap:98 H264/90000\r\n"
             "a=recvonly\r\n"
             "y=%s\r\n",
             device, basicData::comMap["sip-ip"].c_str(), basicData::comMap["sip-ip"].c_str(), RTPPORT, ssrc.c_str());
    osip_message_set_body(inv_msg, sdp, strlen(sdp));
    /*********************大华nvr修改**************************** */
    // 该处代码临时修改，已验证是正确的
    sprintf(contact, "sip:%s@%s:%d", device, basicData::comMap["sip-ip"].c_str(), basicData::comMap["sip-port"].c_str());
    osip_message_set_contact(inv_msg, contact);
    /******************************************************************************** */

    osip_message_set_content_type(inv_msg, "application/sdp");

    int call_id = eXosip_call_send_initial_invite(sip_context, inv_msg);

    if (call_id > 0)
    {
        if (log_write)
        {
        spdlog::info("eXosip_call_send_initial_invite success: call_id={}", call_id);
        }
    }
    else
    {
        if (log_write)
        {
        spdlog::error("eXosip_call_send_initial_invite error: call_id={}", call_id);
        }
    }
    return ret;
}
/*******************对下设备注册时的回复********************** */
void Device::response_register(shared_ptr<eXosip_event_t> evtp)
{

    ostringstream sqlStr;
    osip_authorization_t *auth = nullptr;
    osip_message_get_authorization(evtp->request, 0, &auth);

    if (auth && auth->username)
    {

        char *method = NULL,           // REGISTER
            *algorithm = NULL,         // MD5
                *username = NULL,      // 340200000013200000024
                    *realm = NULL,     // sip�����������ͻ��ˣ��ͻ���Я�����ύ������sip������
                        *nonce = NULL, // sip�����������ͻ��ˣ��ͻ���Я�����ύ������nonce
                            *nonce_count = NULL,
             *uri = NULL, // sip:34020000002000000001@3402000000
                 *deviceID = NULL,
             *fromUrl = NULL;

        osip_contact_t *contact = nullptr;
        if (-1 == osip_message_get_contact(evtp->request, 0, &contact))
        {
            if (log_write)
            {
            spdlog::error("Get Message Contact Error!");
            }
        }

        sqlStr << "insert or ignore into device(deviceid, ip, registerTime, port) values(";
        osip_from_t *fromHead = osip_message_get_from(evtp->request);
        if (fromHead != nullptr && fromHead->url != nullptr)
        {
            osip_uri_to_str(fromHead->url, &fromUrl);
            if (log_write)
            {
            spdlog::info("From Head Url: {}", fromUrl);
            }
            deviceID = strchr(fromUrl, '@');
            *deviceID = '\0';                // 从 @ 处截断fromUrl
            deviceID = strchr(fromUrl, ':'); // 查找 “ : ” 的位置
            deviceID += 1;   
            if (log_write)
            {                // 从 “ ：”后面开始
            spdlog::info("Get Device ID: {}", deviceID);
            }
            sqlStr << "'" << deviceID << "',"; // sqlite字符串用' '括起来
        }

        method = evtp->request->sip_method;
        char calc_response[HASHHEXLEN];
        HASHHEX HA1, HA2 = "", Response;

#define SIP_STRDUP(field) \
    if (auth->field)      \
    (field) = osip_strdup_without_quote(auth->field)

        SIP_STRDUP(algorithm);
        SIP_STRDUP(username);
        SIP_STRDUP(realm);
        SIP_STRDUP(nonce);
        SIP_STRDUP(nonce_count);
        SIP_STRDUP(uri);

        DigestCalcHA1(algorithm, username, realm, basicData::comMap["sip-password"].c_str(), nonce, nonce_count, HA1);
        DigestCalcResponse(HA1, nonce, nonce_count, auth->cnonce, auth->message_qop, 0, method, uri, HA2, Response);

        HASHHEX temp_HA1;
        HASHHEX temp_response;
        DigestCalcHA1("REGISTER", username, basicData::comMap["sip-domain"].c_str(), basicData::comMap["sip-password"].c_str(), basicData::comMap["sip-id"].c_str(), NULL, temp_HA1);
        DigestCalcResponse(temp_HA1, basicData::comMap["sip-id"].c_str(), NULL, NULL, NULL, 0, method, uri, NULL, temp_response);
        memcpy(calc_response, temp_response, HASHHEXLEN);

        if (!memcmp(calc_response, Response, HASHHEXLEN))
        {
            response_message_answer(evtp, 200);

            ostringstream from_uri;
            ostringstream reoute;
            ostringstream to_uri;
            from_uri << "sip:" << basicData::comMap["sip-id"].c_str() << "@" << basicData::comMap["sip-ip"].c_str() << ":" << basicData::comMap["sip-port"].c_str();
            to_uri << "sip:" << deviceID << "@" << contact->url->host << ":" << contact->url->port;
            if (log_write)
            {
            spdlog::debug("Camera registration success,ip={},port={},device={}", strdup(contact->url->host), atoi(contact->url->port), strdup(username));
            }
            char pTime[32] = {0};
            GetCurrentTime(pTime);
            sqlStr << "'" << contact->url->host << "','" << pTime << "'," << contact->url->port << ");";
            if (log_write)
            {
            spdlog::debug("Sql Change Command Is : {}", sqlStr.str().c_str());
            }
            ostringstream querCmd;
            querCmd << "Select * from device where deviceid='" << deviceID << "';";
            if (log_write)
            {
            spdlog::debug("Sql Query Command Is : {}", querCmd.str().c_str());
            }
            int row = 0, column = 0;
            sqlData->querySqlData(querCmd.str(), &row, &column);
            if (row == 0) // 查询是否有 deviceID 的设备,没有则注册
            {
                sqlData->changeSqlData(sqlStr.str()); // 只注册一次，registerTime 是首次注册时间
            }

            string fromSip = from_uri.str();
            string toSip = to_uri.str();
            deviceinfo_query(to_string(get_sn()), fromSip, toSip, deviceID);
            catalog_query(to_string(get_sn()), fromSip, toSip, deviceID);
        }
        else
        {
            this->response_message_answer(evtp, 401);
            if (log_write)
            {
            spdlog::info("Camera registration error, p={},port={},device={}", strdup(contact->url->host), contact->url->port, strdup(username));
            }
        }

        osip_free(algorithm);
        osip_free(username);
        osip_free(realm);
        osip_free(nonce);
        osip_free(nonce_count);
        osip_free(uri);
        osip_free(fromUrl);
    }
    else
    {
        response_register_401unauthorized(evtp);
    }

    //    sip_print(evtp);
    return;
}

void Device::response_invite_ack(shared_ptr<eXosip_event_t> evtp)
{ // 对下端设备发送ack请求

    if (!evtp || !evtp->request)
    {
        if (log_write)
        {
        spdlog::error("Invalid event or request in response_invite_ack");
        }
        return;
    }

    // 获取 To 字段的 URI
    osip_to_t *to_field;
    osip_to_clone(evtp->request->to, &to_field);
    if (!to_field || !to_field->url)
    {
        if (log_write)
        {
        spdlog::error("To field is missing or invalid in the request!");
        }
        return;
    }

    char *s;
    size_t len;

    osip_message_t *msg = nullptr;
    int ret = eXosip_call_build_ack(sip_context, evtp->did, &msg);
    osip_message_set_uri(msg, to_field->url);
    if (!ret && msg)
    {
        // for(int i=0;i<2;i++)
        //  {
        eXosip_call_send_ack(sip_context, evtp->did, msg);
        //  }

        osip_message_to_str(evtp->request, &s, &len);
        if (log_write)
        {
            spdlog::debug("\nprint ack_request start\ntype={}\n{}\nprint ack_request end\n", evtp->type, s);
        }
    }
    else
    {
        if (log_write)
        {
        spdlog::error("eXosip_call_send_ack error={}", ret);
        }
    }

    /*
    char *s;
    size_t len;

    osip_message_t *msg = nullptr;
    int ret = eXosip_call_build_ack(sip_context, evtp->did, &msg);
    if (!ret && msg)
    {
        eXosip_call_send_ack(sip_context, evtp->did, msg);
        osip_message_to_str(evtp->request, &s, &len);
        spdlog::debug("\nprint ack_request start\ntype={}\n{}\nprint ack_request end\n", evtp->type, s);
    }
    else
    {
        spdlog::error("eXosip_call_send_ack error={}", ret);
    }
        */
}

void Device::sip_print(shared_ptr<eXosip_event_t> evtp)
{
    char *s;
    size_t len;
    int i;
    i = osip_message_to_str(evtp->request, &s, &len);
    if (i == 0)
    {
        if (log_write)
        {
            spdlog::debug("sip_print request start, request type={}\n{}\nsip_print request end\n", evtp->type, s);
        }
    }
    i = osip_message_to_str(evtp->response, &s, &len);
    if (i == 0)
    {
        if (log_write)
        {
            spdlog::debug("sip_print response start, response type={}\n{}\nsip_print response end\n\n", evtp->type, s);
        }
    }
    osip_free(s);
}

void Device::dump_osip_message(char* info,osip_message *message)
{
    char *s;
    size_t len;
    if (0 == osip_message_to_str(message, &s, &len))
    {
        if (log_write)
        {
            spdlog::debug("\nprint{}:\n  {}\n", info, s);
        }
    }
    osip_free(s);
}
void Device::dump_request(shared_ptr<eXosip_event_t> evtp)
{
    char *s;
    size_t len;
    if (0 == osip_message_to_str(evtp->request, &s, &len))
    {
        if (log_write)
        {
            spdlog::debug("\nprint request start\ntype={}\n{}\nprint request end\n", evtp->type, s);
        }
    }
    osip_free(s);
}

void Device::dump_response(shared_ptr<eXosip_event_t> evtp)
{
    char *s;
    size_t len;
    if (0 == osip_message_to_str(evtp->response, &s, &len))
    {
        if (log_write)
        {
            spdlog::debug("\nprint response start\ntype={}\n{}\nprint response end\n", evtp->type, s);
        }
    }
    osip_free(s);
}

osip_message_t *Device::invite_200OK(shared_ptr<eXosip_event_t> event)
{
    /*
        // ����һ���յ�200 OK��Ϣ
        osip_message_t *message = NULL;
        eXosip_lock();
        eXosip_message_build_answer(sip_context, event->tid, 200, &msg);
        eXosip_unlock();

        // ����ͨ��ͷ�ֶ�
        osip_from_t *from = osip_from_parse(eXosip_event_get_header(event, "From", 0));
        osip_message_set_from(message, from);
        osip_to_t *to = osip_to_parse(eXosip_event_get_header(event, "To", 0));
        osip_message_set_to(message, to);
        osip_cseq_t *cseq = osip_cseq_parse(osip_message_get_header(message, "CSeq", 0));
        osip_message_set_cseq(message, cseq);
        osip_call_id_t *callid = osip_call_id_parse(eXosip_event_get_header(event, "Call-ID", 0));
        osip_message_set_call_id(message, callid);

        // �����ض�ͷ�ֶ�
        osip_message_set_header(message, "Contact", "<sip:localhost:5069>");
        osip_message_set_header(message, "Content-Type", "application/sdp");
        osip_message_set_header(message, "User-Agent", "LibOSIP2");

        // ������Ϣ����
        osip_message_set_reason_phrase(message, "OK");
        osip_message_set_body(message, "v=0\r\no=root 1234 5678 IN IP4 192.168.0.1\r\ns=session\r\nc=IN IP4 192.168.0.1\r\nt=0 0\r\na=sendonly\r\nm=video 5000 RTP/AVP 96");

        // ���л���Ϣ������
        char *msgstr;
        int len = osip_message_to_str(message, &msgstr);
        if (len == OSIP_SUCCESS) {
            // ��msgstr���͵�Ŀ���ַ
            printf("SIP Message:\n%s\n", msgstr);
            osip_free(msgstr);
        }

        // �ͷ���Ϣ
        osip_message_free(message);
    */
}

void Device::message_control_deal(pugi::xml_node root_node)
{
    auto cmd_sn = get_cmd_sn(root_node);
    string cmd = get<0>(cmd_sn);
    string sn = get<1>(cmd_sn);
    if (log_write)
    {
    spdlog::info("Control CmdType: {}, SN: {}", cmd, sn);
    }
    if ("Catalog" == cmd)
    {
        process_catalog_control(sn, root_node);
    }
    else if ("DeviceStatus" == cmd)
    {
        process_devicestatus_control(sn);
    }
    else if ("DeviceInfo" == cmd)
    {
        process_deviceinfo_control(sn, root_node);
    }
    else if ("DeviceControl" == cmd)
    {
        process_devicecontrol_control(sn, root_node);
    }
    else if ("RecordInfo" == cmd)
    {
        process_recordinfo_control(sn, root_node);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("Control unhandled cmd: {}", cmd);
        }
    }
}

void Device::message_query_deal(pugi::xml_node root_node, char *body)
{
    auto cmd_sn = get_cmd_sn(root_node);
    string cmd = get<0>(cmd_sn);
    string sn = get<1>(cmd_sn);
    if (log_write)
    {
    spdlog::info("Query CmdType: {}, SN: {}", cmd, sn);
    }
    if ("Catalog" == cmd)
    {
        process_catalog_query(sn, root_node);
    }
    else if ("DeviceStatus" == cmd)
    {
        process_devicestatus_query(sn);
    }
    else if ("DeviceInfo" == cmd)
    {
        process_deviceinfo_query(sn, root_node);
    }
    else if ("DeviceControl" == cmd)
    {
        process_devicecontrol_query(sn);
    }
    else if ("RecordInfo" == cmd)
    {
        process_recordinfo_query(sn, root_node, body);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("Query unhandled cmd: {}", cmd);
        }
    }
}

void Device::process_catalog_deal(string sn, pugi::xml_node root_node, char *parentID)
{
    if (log_write)
    {
    spdlog::info("process_catalog_deal");
    }

    auto deviceID = root_node.child("DeviceID");
    auto sumNum = root_node.child("SumNum");
    auto deviceList = root_node.child("DeviceList");

    if (!deviceID)
    {
        if (log_write)
        {
        spdlog::error("Cannot Get The DeviceID From DeviceInfo Data!");
        }
        return;
    }
    if (!deviceList)
    {
        if (log_write)
        {
        spdlog::error("Get Device List Wrong!");
        }
        return;
    }

    auto devNum = deviceList.attribute("Num");

    int devCount = stoi(devNum.value());
    int i;

    for (pugi::xml_node item : deviceList.children("Item"))
    {

        auto sDeviceID = item.child("DeviceID");
        auto sName = item.child("Name");
        auto sManufacturer = item.child("Manufacturer");
        auto sModel = item.child("Model");
        auto sOwner = item.child("Owner");
        auto sCivilCode = item.child("CivilCode");
        auto sAddress = item.child("Address");
        auto sParental = item.child("Parental");
        auto sParentID = item.child("ParentID");
        auto sSafetyWay = item.child("SafetyWay");
        auto sRegisterWay = item.child("RegisterWay");
        auto sSecrecy = item.child("Secrecy");
        auto sStatus = item.child("Status");
        if (!sDeviceID)
        {
            if (log_write)
            {
            spdlog::error("Cannot Get The DeviceID From Response DeviceInfo Data!");
            }
            return;
        }

        ostringstream sqlSelStr;
        sqlSelStr << "select * from device_channel where channelId='" << sDeviceID.child_value() << "';";
        if (log_write)
        {
        spdlog::info(sqlSelStr.str());
        }
        int row = 0, column = 0;
        sqlData->querySqlData(sqlSelStr.str(), &row, &column);
        if (0 == row)
        {
            if (log_write)
            {
            spdlog::info("There Is No Equment");
            }
            ostringstream sqlChgStr;
            sqlChgStr << "insert into device_channel(channelId, name, manufacturer, model, owner, civilCode,";
            sqlChgStr << "address, parentId, safetyWay, registerWay, secrecy, status, parental) values('" << sDeviceID.child_value() << "', '"
                      << sName.child_value() << "','" << sManufacturer.child_value() << "','" << sModel.child_value() << "','"
                      << sOwner.child_value() << "','" << sCivilCode.child_value() << "','" << sAddress.child_value() << "','"
                      << parentID /*sParentID.child_value()*/ << "','" << sSafetyWay.child_value() << "','" << sRegisterWay.child_value() << "','"
                      << sSecrecy.child_value() << "','" << sStatus.child_value() << "','" << sParental.child_value() << "');";
                      if (log_write)
                      {
                      spdlog::info(sqlChgStr.str());
                      }
            sqlData->changeSqlData(sqlChgStr.str());
        }
        else
        {
            ostringstream sqlChgStr;
            sqlChgStr << "update device_channel set channelId = '" << sDeviceID.child_value() << "', name='"
                      << sName.child_value() << "',manufacturer='" << sManufacturer.child_value() << "',model='" << sModel.child_value()
                      << "',owner='" << sOwner.child_value() << "', civilCode='" << sCivilCode.child_value() << "', address='"
                      << sAddress.child_value() << "', parentId='" << parentID /*sParentID.child_value()*/ << "', safetyWay='" << sSafetyWay.child_value()
                      << "',registerWay='" << sRegisterWay.child_value() << "',secrecy='" << sSecrecy.child_value() << "',status='"
                      << sStatus.child_value() << "', parental='" << sParental.child_value() << "' where channelId='" << sDeviceID.child_value() << "';";
                      if (log_write)
                      {
                      spdlog::info(sqlChgStr.str());
                      }
            sqlData->changeSqlData(sqlChgStr.str());
        }
    }

    return;
}

void Device::process_recordinfo_deal(string sn, char *body)
{
    if (log_write)
    {
    spdlog::debug("Message RecordInfo Body: {} ", body);
    }
    ostringstream from_url;
    ostringstream to_url;

    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-ip"] << ":" << basicData::comMap["sip-port"];
    to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];

    stringstream ss;
    ss << body;

    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", to_url.str().c_str(), from_url.str().c_str(), nullptr);
    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("Build request failed: {}", status);
        }
        return;
    }

    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
        if (log_write)
        {
        spdlog::debug("Send RecordInfo Message: {}", ss.str());
        }
    }
}

void Device::process_devicecontrol_deal(string sn)
{
    if (log_write)
    {
    spdlog::info("process_devicecontrol_deal");
    }
}

void Device::process_devicestatus_deal(string sn)
{
    if (log_write)
    {
    spdlog::info("process_devicestatus_deal");
    }
}

void Device::process_deviceinfo_deal(pugi::xml_node root_node)
{
    if (log_write)
    {
    spdlog::info("process_deviceinfo_deal");
    }
    auto deviceID = root_node.child("DeviceID");
    auto deviceName = root_node.child("DeviceName");
    auto manufacturer = root_node.child("Manufacturer");
    auto model = root_node.child("Model");
    auto firmware = root_node.child("Firmware");
    auto channel = root_node.child("Channel");
    auto result = root_node.child("Result");

    if (!deviceID)
    {
        if (log_write)
        {
        spdlog::error("Cannot Get The DeviceID From DeviceInfo Data!");
        }
        return;
    }

    string res = result.child_value();
    if (res != "OK")
    {
        auto reason = root_node.child("Reason");
        if (log_write)
        {
        spdlog::error("Query {} DeviceInfo ERROR!, Reason : {}", deviceID.child_value(), reason.child_value());
        }
        return;
    }

    ostringstream sqlStr;
    sqlStr << "update device set manufacturer='" << manufacturer.child_value() << "', model = '" << model.child_value()
           << "',firmware = '" << firmware.child_value() << "'" << " where deviceid='" << deviceID.child_value() << "';";
           if (log_write)
           {
           spdlog::info("Update SqlDate : {}", sqlStr.str());
           }
    sqlData->changeSqlData(sqlStr.str());
}

void Device::message_response_deal(pugi::xml_node root_node, char *parentID, char *body)
{
    auto cmd_sn = get_cmd_sn(root_node);
    string cmd = get<0>(cmd_sn);
    string sn = get<1>(cmd_sn);
    if (log_write)
    {
    spdlog::info("Received Response CmdType: {}, SN: {}, parentID: {}", cmd, sn, parentID);
    }
    if ("Catalog" == cmd)
    {
        process_catalog_deal(sn, root_node, parentID);
    }
    else if ("DeviceStatus" == cmd)
    {
        process_devicestatus_deal(sn);
    }
    else if ("DeviceInfo" == cmd)
    {
        process_deviceinfo_deal(root_node);
    }
    else if ("DeviceControl" == cmd)
    {
        process_devicecontrol_deal(sn);
    }
    else if ("RecordInfo" == cmd)
    {
        process_recordinfo_deal(sn, body);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("Message Response unhandled cmd: {}", cmd);
        }
    }
}

void Device::message_notify_deal(pugi::xml_node root_node)
{
    if (log_write)
    {
    spdlog::info("message_notify_deal");
    }
}

int get_IPPort_from_sql(void *sql, int column, char **value, char **name)
{
    IPPort *ip_port = (IPPort *)sql;
    for (int i = 0; i < column; i++)
    {
        if (string(name[i]) == "ip")
        {
            ip_port->ip = value[i];
        }
        else if (string(name[i]) == "port")
        {
            ip_port->port = value[i];
        }
    }
    if (log_write)
    {
    spdlog::info("GET ip : {} ,port : {}", ip_port->ip, ip_port->port);
    }
    return 0; // 回调函数必须返回0，否则报query aborted错误
}

// 获取消息体的某一行的值，如 t=1715278611 1715280020 返回 1715278611 1715280020
string Device::message_invite_get_line(shared_ptr<eXosip_event_t> evtp, char *c)
{
    if (log_write)
    {
    spdlog::info("Message Invite Get Line!");
    }
    osip_body_t *sdp_body = NULL;
    osip_message_get_body(evtp->request, 0, &sdp_body);
    if (nullptr == sdp_body)
    {
        if (log_write)
        {
        spdlog::error("Message Invite Get {}= Failed!", c);
        }
        return "";
    }

    osip_message_t *message = evtp->request;
    string flg;
    flg.append(c);
    string body = sdp_body->body;
    auto l_sdp_first_index = body.find(flg.c_str());
    if (l_sdp_first_index == body.npos)
    {
        if (log_write)
        {
        spdlog::debug("Not Find {}= In Message Body!", c);
        }
        return "";
    }
    auto l_sdp = body.substr(l_sdp_first_index);
    auto l_sdp_last_index = l_sdp.find("\r\n");
    string l = l_sdp.substr(2, l_sdp_last_index - 2);
    if (log_write)
    {
    spdlog::debug("{}: {}", c, l);
    }
    return l;
}

string Device::message_invite_get_ssrc(shared_ptr<eXosip_event_t> evtp)
{
    osip_body_t *sdp_body = NULL;
    osip_message_get_body(evtp->request, 0, &sdp_body);
    if (nullptr == sdp_body)
    {
        if (log_write)
        {
        spdlog::error("Message Invite Get Ssrc Failed!");
        }
        return "";
    }

    osip_message_t *message = evtp->request;

    string body = sdp_body->body;
    auto y_sdp_first_index = body.find("y=");
    if (y_sdp_first_index == body.npos)
    {
        if (log_write)
        {
        spdlog::debug("No Ssrc In Message Body!");
        }
        return "";
    }
    auto y_sdp = body.substr(y_sdp_first_index);
    auto y_sdp_last_index = y_sdp.find("\r\n");
    ssrc = y_sdp.substr(2, y_sdp_last_index - 2);
    if (log_write)
    {
    spdlog::debug("ssrc: {}", ssrc);
    }
    return ssrc;
}

void Device::message_invite_deal(shared_ptr<eXosip_event_t> evtp)
{
    if (log_write)
    {
    spdlog::info("Message Invite Deal!");
     sip_print(evtp);
    }
    osip_body_t *sdp_body = nullptr;
    osip_message_get_body(evtp->request, 0, &sdp_body);
    if (sdp_body == nullptr)
    {
        if (log_write)
        {
        spdlog::error("Invite Has No Message Body!");
        }
        return;
    }

    call_id = evtp->cid;
    dialog_id = evtp->did;
    tran_id = evtp->tid;
    auto sdp_msg = eXosip_get_remote_sdp(sip_context, evtp->did);
    if (!sdp_msg)
    {
        if (log_write)
        {
        spdlog::error("Get Sip Remote Sdp failed!");
        }
        return;
    }
    else
    {
        int count = 0;
        if (log_write)
        {
        spdlog::debug("SDP MSG Print");
        }
#define sdpCheck(sdpData)                     \
    spdlog::debug("Count : {}", count++);     \
    if (sdpData)                              \
    {                                         \
        spdlog::debug(" data : {}", sdpData); \
    }
        sdpCheck(sdp_msg->v_version)
            printf("local_o_username=%s \n", sdp_msg->o_username);
        sdpCheck(sdp_msg->o_username)
            sdpCheck(sdp_msg->o_sess_id)
                sdpCheck(sdp_msg->o_sess_version)
                    sdpCheck(sdp_msg->o_addrtype)
                        sdpCheck(sdp_msg->o_addr)
                            sdpCheck(sdp_msg->s_name)
                                sdpCheck(sdp_msg->i_info)
                                    sdpCheck(sdp_msg->u_uri)
    }

    auto connection = eXosip_get_video_connection(sdp_msg);
    if (!connection)
    {
        if (log_write)
        {
        spdlog::error("eXosip_get_video_connection failed");
        }
        return;
    }
    else
    {
        int count = 0;
        if (log_write)
        {
        spdlog::debug("CONNECT MSG Print");
        }
        sdpCheck(connection->c_nettype)
            sdpCheck(connection->c_addrtype)
                sdpCheck(connection->c_addr)
                    sdpCheck(connection->c_addr_multicast_ttl)
                        sdpCheck(connection->c_addr_multicast_int)
    }

    auto video_sdp = eXosip_get_video_media(sdp_msg);
    if (!video_sdp)
    { if (log_write)
        {
        spdlog::error("eXosip_get_video_media failed");
        }
        return;
    }
    else
    {
        int count = 0;
        if (log_write)
        {
        spdlog::debug("VIDEO SDP MSG Print");
        }
        sdpCheck(video_sdp->m_media)
            sdpCheck(video_sdp->m_port)
                sdpCheck(video_sdp->m_number_of_port)
                    sdpCheck(video_sdp->m_proto)
                        sdpCheck(video_sdp->i_info)
    }
    if (string(sdp_msg->s_name) == "Playback")
    {
        if (log_write)
        {
        spdlog::debug("Play Back Body!");
        }
        string t = message_invite_get_line(evtp, "t=");
        int status;

        // 记录200OK回复的osip_message_t,以便IPC回复完INVITE的ACK后在回复上级
        status = eXosip_call_build_answer(sip_context, evtp->tid, 200, &invite_answer_msg);
        if (status != 0)
        {
            if (log_write)
            {
            spdlog::error("Call invite build Playback 200 answer failed! status : {}", status);
            }
            invite_answer_msg = nullptr;
        }

        ostringstream sdpStr;
        sdpStr << "v=0\r\n"
                  "o="
               << sdp_msg->o_username << " 0 0 IN IP4 " << basicData::comMap["sip-ip"] << "\r\n"
                                                                                          "s="
               << sdp_msg->s_name << "\r\n"
                                     "t="
               << t;

        sdpStr << "c=IN IP4 " << basicData::comMap["sip-ip"] << "\r\n"
                                                                "m=video "
               << basicData::comMap["sip-port"] << " RTP/AVP 96 97 98\r\n"
                                                   "a=rtpmap:96 PS/90000\r\n"
                                                   "a=rtpmap:97 MPEG4/90000\r\n"
                                                   "a=rtpmap:98 H264/90000\r\n"
                                                   "a=recvonly\r\n"
                                                   "y="
               << ssrc << "\r\n";
        osip_message_set_body(invite_answer_msg, sdpStr.str().c_str(), sdpStr.str().length());

        osip_message_set_content_type(invite_answer_msg, "application/sdp");

        osip_message_t *message = evtp->request;

        status = eXosip_call_build_answer(sip_context, evtp->tid, 101, &message);
        if (status != 0)
        {
            if (log_write)
            {
            spdlog::error("Call invite build Playback 100 answer failed! tid:{}, status : {}", evtp->tid, status);
            }
            return;
        }
        eXosip_call_send_answer(sip_context, evtp->tid, 101, message);

        ostringstream sqlStr;
        sqlStr << "select parentId from device_channel where channelId='" << sdp_msg->o_username << "';";

        int row = 0, column;
        char **pazResult = sqlData->querySqlData(sqlStr.str(), &row, &column);
        if (row != 1)
        {
            if (log_write)
            {
            spdlog::error("Query ChannelID {} Failed! ", sdp_msg->o_username);
            }
            return;
        }

        string deviceID = pazResult[column];
        ostringstream execStr;
        execStr << "select ip, port from device where deviceid='" << deviceID << "';";
        //    char ip_port[32] = {0};
        IPPort ip_port;
        sqlData->execSqlData(execStr.str(), get_IPPort_from_sql, &ip_port);

        request_invite_playback(evtp, sdp_msg->o_username, sdp_msg->o_username, ip_port.ip.c_str(), stoi(ip_port.port));
    }
    else
    {
        if (log_write)
        {
        spdlog::debug("Play Body!");
        }
        string ssrc = message_invite_get_ssrc(evtp);
        if (ssrc == "")
        {
            ssrc = "0100000001";
        }

        // 记录200OK回复的osip_message_t,以便IPC回复完INVITE的ACK后在回复上级
        int status = eXosip_call_build_answer(sip_context, evtp->tid, 200, &invite_answer_msg);
        if (status != 0)
        {
            if (log_write)
            {
            spdlog::error("Call invite build Play 200 answer failed! tid:{} , status : {}", evtp->tid, status);
            }
            invite_answer_msg = nullptr;
        }

        ostringstream sdpStr;
        sdpStr << "v=0\r\n"
                  "o="
               << sdp_msg->o_username << " 0 0 IN IP4 " << basicData::comMap["sip-ip"] << "\r\n"
                                                                                          "s="
               << sdp_msg->s_name << "\r\n"
                                     "t=0 0\r\n";

        sdpStr << "c=IN IP4 " << basicData::comMap["sip-ip"] << "\r\n"
                                                                "m=video "
               << basicData::comMap["sip-port"] << " RTP/AVP 96 97 98\r\n"
                                                   "a=rtpmap:96 PS/90000\r\n"
                                                   "a=rtpmap:97 MPEG4/90000\r\n"
                                                   "a=rtpmap:98 H264/90000\r\n"
                                                   "a=recvonly\r\n"
                                                   "y="
               << ssrc << "\r\n";
        osip_message_set_body(invite_answer_msg, sdpStr.str().c_str(), strlen(sdpStr.str().c_str()));

        osip_message_set_content_type(invite_answer_msg, "application/sdp");

        osip_message_t *message = evtp->request;

        status = eXosip_call_build_answer(sip_context, evtp->tid, 181, &message);
        if (status != 0)
        {
            if (log_write)
            {
            spdlog::error("Call invite build Play 181 answer failed! status : {}", status);
            }
            return;
        }

        eXosip_call_send_answer(sip_context, evtp->tid, 181, message);

        ostringstream sqlStr;
        sqlStr << "select parentId from device_channel where channelId='" << sdp_msg->o_username << "';";

        int row = 0, column;
        char **pazResult = sqlData->querySqlData(sqlStr.str(), &row, &column);
        if (row != 1)
        {
            if (log_write)
            {
            spdlog::error("Query ChannelID {} Failed! ", sdp_msg->o_username);
            }
            return;
        }

        string deviceID = pazResult[column];

        ostringstream execStr;
        execStr << "select ip, port from device where deviceid='" << deviceID << "';";
        //    char ip_port[32] = {0};
        IPPort ip_port;
        sqlData->execSqlData(execStr.str(), get_IPPort_from_sql, &ip_port);
        printf("o_username=%s deviceID=%s ip=%s port=%s\n", sdp_msg->o_username, deviceID.c_str(), ip_port.ip.c_str(), ip_port.port.c_str());
        request_invite(sdp_msg->o_username, ip_port.ip.c_str(), stoi(ip_port.port.c_str()), ssrc);
    }
}

void Device::message_deal(shared_ptr<eXosip_event_t> evt)
{
    char *parentID = NULL, *fromUrl = NULL;

    osip_body_t *body = nullptr;
    osip_message_get_body(evt->request, 0, &body);
    if (body == nullptr)
    {
        if (log_write)
        {
        spdlog::error("New Message Has No Body!");
        }
        return;
    }

    send_response_ok(evt);

    pugi::xml_document document;
    if (!document.load(body->body))
    {
        if (log_write)
        {
        spdlog::error("Cannot Parse The XML!");
        }
        return;
    }

    pugi::xml_node root_node = document.first_child();
    if (!root_node)
    { if (log_write)
        {
        spdlog::error("Cannot Get Root Node Of XML!");
        }
        return;
    }

    osip_from_t *fromHead = osip_message_get_from(evt->request);
    if (fromHead != nullptr && fromHead->url != nullptr)
    {
        osip_uri_to_str(fromHead->url, &fromUrl);
        if (log_write)
        {
        spdlog::info("Deal Message From Head Url: {}", fromUrl);
        }
        parentID = strchr(fromUrl, '@');
        *parentID = '\0';                // 从 @ 处截断fromUrl
        parentID = strchr(fromUrl, ':'); // 查找 “ : ” 的位置
        parentID += 1;                   // 从 “ ：”后面开始
        if (log_write)
        {
        spdlog::info("Deal Message Get Device ID: {}", parentID);
        }
    }

    string root_name = root_node.name();

    // 应用流程中命令的名称和说明可以查询GB28181文档 A.1 。
    /*
        分类            名称        说明
                        Control     表示一个控制的动作
        请求命令        Query       表示一个查询的动作
                        Notify      表示一个通知的动作
        应答命令        Response    表示一个请求动作的应答
    */
    if ("Control" == root_name)
    {
        message_control_deal(root_node); // 处理对上端设备控制请求的回复
        dump_request(evt);
    }
    else if ("Query" == root_name) // 处理对上端设备查询请求的回复
    {
        message_query_deal(root_node, body->body);
        dump_request(evt);
    }
    else if ("Notify" == root_name) // 处理对上端提示请求的回复
    {
        message_notify_deal(root_node);
        dump_request(evt);
    }
    else if ("Response" == root_name) // 处理对下端设备请求的回复
    {
        message_response_deal(root_node, parentID, body->body);
        dump_response(evt);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("Message unhandled cmd: {}", root_name);
        }
    }
    osip_free(fromUrl);
    return;
}

void Device::process_request()
{

    while (is_running)
    {
        auto evt = shared_ptr<eXosip_event_t>(eXosip_event_wait(sip_context, 0, 100), eXosip_event_free);

        if (evt == nullptr)
        {
            continue;
        }
        if(log_write)
        {
            spdlog::debug("Recv Sip Print : \n");
        }
        
        sip_print(evt);

        switch (evt->type)
        {
        case eXosip_event_type::EXOSIP_REGISTRATION_SUCCESS:
        { // 对上设备注册成功
            is_register = true;
            if (basicData::comMap["cascade-protocol"] == "B")
            {
                osip_cseq_t *ceq = osip_message_get_cseq(evt->response);
                if (string(ceq->method) == "REGISTER")
                {
                    osip_from_t *from = osip_message_get_from(evt->response);
                    osip_to_t *to = osip_message_get_to(evt->response);
                    osip_call_id_t *callID = osip_message_get_call_id(evt->response);
                }
            }
            break;
        }
        case eXosip_event_type::EXOSIP_REGISTRATION_FAILURE:
        { // 对上设备注册失败
            if (evt->response == nullptr)
            {
                if (log_write)
                {
                spdlog::error("register 401 has no response !!!");
                }
                break;
            }

            if (401 == evt->response->status_code)
            {
                if (log_write)
                {
                spdlog::info("got response 401 !");
                }
                osip_www_authenticate_t *www_authenticate_header;

                osip_message_get_www_authenticate(evt->response, 0, &www_authenticate_header);

                // if (eXosip_add_authentication_info(sip_context, basicData::comMap["cascade-username"].c_str(),
                //                                    basicData::comMap["cascade-id"].c_str(), basicData::comMap["sip-password"].c_str(),
                //                                    "MD5", www_authenticate_header->realm))
                  if (eXosip_add_authentication_info(sip_context, basicData::comMap["sip-id"].c_str(), basicData::comMap["cascade-username"].c_str(),
                                                   basicData::comMap["cascade-password"].c_str(),
                                                   "MD5", www_authenticate_header->realm))                                  
                {
                    if (log_write)
                    {
                    spdlog::error("register add auth failed");
                    }
                    break;
                };
                // osip_message_set_header(evt->request, "Authorization", "Digest username=\"28000000441110000008\", realm=\"25.78.131.87\", nonce=\"9bd055\", uri=\"sip:34020000002000000028@3402000000\", response=\"8da0556457e49c5f050f2fdcb785d0ad\", algorithm=MD5");

                //  osip_message_set_header(evt->response, "Authorization", "Digest username=\"28000000441110000008\", realm=\"25.78.131.87\", nonce=\"9bd055\", uri=\"sip:34020000002000000028@3402000000\", response=\"8da0556457e49c5f050f2fdcb785d0ad\", algorithm=MD5");
               
                eXosip_lock(sip_context);
                eXosip_automatic_action(sip_context);
                eXosip_unlock(sip_context);
            };
            dump_response(evt);
            break;
        }
        case eXosip_event_type::EXOSIP_MESSAGE_NEW:
        {
            if (log_write)
            {
            spdlog::info("got MESSAGE_NEW");
            }

            if (MSG_IS_REGISTER(evt->request)) // 对下设备注册请求时的回复
            {
                response_register(evt);
            }
            else if (MSG_IS_MESSAGE(evt->request))
            { // 对上、对下请求设备的信息、ptz控制时的请求处理
                message_deal(evt);
            }
            else if (MSG_IS_BYE(evt->request))
            {
                if (log_write)
                {
                spdlog::info("got BYE message");
                }
                send_response_ok(evt);

                send_bye_toIPC(evt);

                string ssrc = message_invite_get_ssrc(evt);
                string ssrcHex;
                if (ssrc == "")
                {
                    ssrc = "0100000001";
                    ssrcHex = decimal_to_hex(atoll(ssrc.c_str()));
                }
                else
                {
                    ssrcHex = decimal_to_hex(atoll(ssrc.c_str()));
                }

                is_pushing = false;
                std::string httpStr = "http://127.0.0.1:18082/index/api/stopSendRtp?secret=035c73f7bb6b4889a715d9eb2d1925cc&vhost=__defaultVhost__&app=rtp&stream="; // test&ssrc=06F5E666&dst_url=";
                httpStr.append(ssrcHex).append("&ssrc=").append(ssrc);
                if (log_write)
                {
                spdlog::info("Stop Send Rtp Url : {}", httpStr);
                }
                // sleep(3);
                curl_easy_setopt(curl, CURLOPT_URL, httpStr.c_str());
                res = curl_easy_perform(curl); // ִ��
                if (CURLE_OK != res)
                {
                    if (log_write)
                    {
                    spdlog::info("Http Url Send Bye Failed! : {}", res);
                    }
                    break;
                }
                else
                {
                    if (log_write)
                    {
                    spdlog::info("Http Url Send BYE OK!");
                    }
                    break;
                }
                break;
            }
            break;
        }
        case eXosip_event_type::EXOSIP_CALL_INVITE:
        { // 收到对上设备 INVITE 请求后进行的处理
            if (log_write)
            {
            spdlog::info("got CALL_INVITE");
            }
            message_invite_deal(evt);
            if (log_write)
            {
            spdlog::info("Call Invite End!");
            }
            break;
        }
        case eXosip_event_type::EXOSIP_CALL_ACK:
        {
            if (log_write)
            {
            spdlog::info("got CALL_ACK: begin pushing rtp stream...");
            }

            break;
        }
        case eXosip_event_type::EXOSIP_CALL_CLOSED:
        {
            if (log_write)
            {
            spdlog::info("got CALL_CLOSED: stop pushing rtp stream...");
            }
            this->dump_request(evt);
            this->dump_response(evt);

            is_pushing = false;
            send_bye_toIPC(evt);

            string ssrc = message_invite_get_ssrc(evt);
            string ssrcHex;
            if (ssrc == "")
            {
                ssrc = "0100000001";
                ssrcHex = decimal_to_hex(atoll(ssrc.c_str()));
            }
            else
            {
                ssrcHex = decimal_to_hex(atoll(ssrc.c_str()));
            }

            std::string httpStr = "http://127.0.0.1:18082/index/api/stopSendRtp?secret=035c73f7bb6b4889a715d9eb2d1925cc&vhost=__defaultVhost__&app=rtp&stream="; // test&ssrc=06F5E666&dst_url=";
            httpStr.append(ssrcHex); 
            if (log_write)
            {                                                                                    // 100000001");
            spdlog::info("stopSendRtp httpStr : {}", httpStr);
            }
            // sleep(5);
            curl_easy_setopt(curl, CURLOPT_URL, httpStr.c_str());
            res = curl_easy_perform(curl); // ִ��
            if (CURLE_OK == res)
            {
                if (log_write)
                {
                spdlog::info("Http Url Send Ok!");
                }
                break;
            }
            else
            {
                if (log_write)
                {
                spdlog::info("Http Url Send Failed! : {}", res);
                }
                break;
            }
            break;
        }
        case eXosip_event_type::EXOSIP_MESSAGE_ANSWERED:
        {
            if (log_write)
            {
            spdlog::info("got MESSAGE_ANSWERED: unhandled");
            }
            break;
        }
        case eXosip_event_type::EXOSIP_CALL_PROCEEDING:
        { // 5     100 Trying 呼叫正在处理中（收到 100 Trying 响应）。
            if (log_write)
            {
            spdlog::info("EXOSIP_CALL_PROCEEDING type={}: When the server receives the Invite (SDP) confirmation reply from the client", evt->type);
            }
            this->dump_request(evt);
            this->dump_response(evt);
            break;
        }
        case eXosip_event_type::EXOSIP_CALL_ANSWERED:
        { // 7      200 OK 呼叫被接听（收到 200 OK 响应），是指的呼叫下端设备
            if (log_write)
            {
            spdlog::info("EXOSIP_CALL_ANSWERED type={}: The server receives an invite (SDP) confirmation reply from the client", evt->type);
            }
            this->dump_request(evt);
            this->dump_response(evt);

            this->response_invite_ack(evt); // 对下设备请求ack

            // call_id = evt->cid;
            // dialog_id = evt->did;
            // 向级联平台回复 200 OK，解析远程 SDP 信息，获取视频媒体信息，构造 HTTP 请求，启动 RTP 流传输
            video_invite_answer(basicData::comMap["cascade-id"].c_str(), basicData::comMap["cascade-ip"].c_str(), stoi(basicData::comMap["cascade-port"]), evt);
            break;
        }
        case eXosip_event_type::EXOSIP_MESSAGE_REQUESTFAILURE:
        {
            if (log_write)
            {
            spdlog::info("EXOSIP_MESSAGE_REQUESTFAILURE: Request  Failure");
            }
            break;
        }
        default:
        {
            if (log_write)
            {
            spdlog::info("unhandled sip evt type: {}", evt->type);
            }
            break;
        }
        }
    }
}

void Device::send_bye_toIPC(shared_ptr<eXosip_event_t> evt)
{
    char *toUrl;
    char *id;
     if (log_write)
        {
          spdlog::info("send_bye_toIPC!");
            sip_print(evt);
        }
    osip_to_t *toHead = osip_message_get_to(evt->request);
    if (toHead != nullptr && toHead->url != nullptr)
    {
        osip_uri_to_str(toHead->url, &toUrl);
        if (log_write)
        {
        spdlog::info("To Head Url: {}", toUrl);
        }
        id = strchr(toUrl, '@'); // 从 @ 处截断toUrl
        *id = '\0';
        id = strchr(toUrl, ':'); // 查找 “ : ” 的位置
        id += 1;                 // 从 “ ：”后面一个地址开始
        printf("local_id=%s\n", id);
        if (log_write)
        {
        spdlog::info("Stop Id Channal : {}", id);
        }
    }

    ostringstream sqlStr;
    sqlStr << "select parentId from device_channel where channelId='" << id << "';";

    int row = 0, column;
    char **pazResult = sqlData->querySqlData(sqlStr.str(), &row, &column);
    if (row != 1)
    {
        if (log_write)
        {
        spdlog::error("Query ChannelID {} Failed! ", id);
        }
        return;
    }

    string deviceID = pazResult[column];
    ostringstream execStr;
    execStr << "select ip from device where deviceid='" << deviceID << "';";

    pazResult = sqlData->querySqlData(execStr.str(), &row, &column);
    if (row != 1)
    {
        if (log_write)
        {
        spdlog::error("Query ip {} from device Failed! ", deviceID);
        }
        return;
    }

    ostringstream from_url;
    ostringstream to_url;
    ostringstream contact;
    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-domain"];
    to_url << "sip:" << id << "@" << pazResult[column];
    contact << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-ip"] << ":" << basicData::comMap["sip-port"];

    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "BYE", to_url.str().c_str(), from_url.str().c_str(), nullptr);

    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("build request failed: {}", status);
        }
        return;
    }

    if (request != nullptr)
    {
        if (-1 == osip_message_set_contact(request, contact.str().c_str()))
        {
            if (log_write)
            {
            spdlog::error("Set contact Failed!");
            }
            return;
        }
        send_request(request);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("Send Bye To IPC Failed!");
        }
    }
    return;
}

void Device::process_catalog_control(string sn, pugi::xml_node root_node)
{
}

void Device::process_catalog_query(string sn, pugi::xml_node root_node)
{
    auto deviceID = root_node.child("DeviceID");

    if (!deviceID)
    {
        if (log_write)
        {
        spdlog::error("Cannot Get The DeviceID From Catalog Info!");
        }
        return;
    }
    string id = deviceID.child_value();
    if (id != basicData::comMap["sip-id"])
    {
        if (log_write)
        {
        spdlog::error("DeviceID Wrong! CatalogID : {}, DeviceID : {}", id, basicData::comMap["sip-id"]);
        }
        return;
    }

    int row, column;
    char **pazResult = sqlData->querySqlData("select channelId, civilCode, status from device_channel;", &row, &column);

    stringstream ss;
    ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
    ss << "<Response>\r\n";
    ss << "<CmdType>Catalog</CmdType>\r\n";
    ss << "<SN>" << sn << "</SN>\r\n";
    ss << "<DeviceID>" << basicData::comMap["cascade-id"] << "</DeviceID>\r\n";
    ss << "<SumNum>" << row << "</SumNum>\r\n";
    ss << "<DeviceList Num=\"" << row << "\">\r\n";

    int i;
    int index = column;
    for (i = 1; i <= row; i++)
    {
        ss << "<Item>\r\n";
        ss << "<DeviceID>" << pazResult[index++] << "</DeviceID>\r\n";
        // index++;
        // ss << "<DeviceID>" <<  id << "</DeviceID>\r\n";
        ss << "<Manufacturer>SC</Manufacturer>\r\n";
        ss << "<Name>IPC</Name>\r\n";
        ss << "<Model>IP Camera</Model>\r\n";
        ss << "<Owner>Owner</Owner>\r\n";
        ss << "<CivilCode>" << pazResult[index++] << "</CivilCode>\r\n";
        // index++;
        ss << "<ParentID>" << id << "</ParentID>\r\n";
        ss << "<RegisterWay>1</RegisterWay>\r\n";
        ss << "<Secrecy>0</Secrecy>\r\n";
        ss << "<Status>" << pazResult[index++] << "</Status>\r\n";
        ss << "</Item>\r\n";
    }
    ss << "</DeviceList>\r\n";
    ss << "</Response>\r\n";
    //    spdlog::info("catalog response: \n{}", ss.str());
    auto request = create_msg();
    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
    }
}

void Device::process_devicestatus_control(string sn)
{
}

void Device::process_devicestatus_query(string sn)
{
    stringstream ss;

    time_t rawtime;
    struct tm *timeinfo;
    time(&rawtime);
    timeinfo = localtime(&rawtime);
    char curtime[72] = {0};
    sprintf(curtime, "%d-%d-%dT%02d:%02d:%02d", (timeinfo->tm_year + 1900), (timeinfo->tm_mon + 1),
            timeinfo->tm_mday, timeinfo->tm_hour, timeinfo->tm_min, timeinfo->tm_sec);

    ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
    ss << "<Response>\r\n";
    ss << "<CmdType>DeviceStatus</CmdType>\r\n";
    ss << "<SN>" << get_sn() << "</SN>\r\n";
    ss << "<DeviceID>" << device_sip_id << "</DeviceID>\r\n";
    ss << "<Result>OK</Result>\r\n";
    ss << "<Online>ONLINE</Online>\r\n";
    ss << "<Status>OK</Status>\r\n";
    ss << "<DeviceTime>" << curtime << "</DeviceTime>\r\n";
    ss << "<Alarmstatus Num=\"0\">\r\n";
    ss << "</Alarmstatus>\r\n";
    ss << "<Encode>ON</Encode>\r\n";
    ss << "<Record>OFF</Record>\r\n";
    ss << "</Response>\r\n";
    if (log_write)
    {
    spdlog::info("devicestatus response: \n{}", ss.str());
    }
    auto request = create_msg();
    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
    }
}

void Device::catalog_query(string sn, string fromIP, string toIP, string deviceID)
{

    stringstream ss;
    ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
    ss << "<Query>\r\n";
    ss << "<CmdType>Catalog</CmdType>\r\n";
    ss << "<SN>" << sn << "</SN>\r\n";
    ss << "<DeviceID>" << deviceID << "</DeviceID>\r\n";
    ss << "</Query>\r\n";
    if (log_write)
    {
    spdlog::info("catalog query: \n{}", ss.str());
    }
    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", toIP.c_str(), fromIP.c_str(), nullptr);
    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("build request failed: {}", status);
        }
    }

    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("request Is Null!");
        }
    }
}

void Device::deviceinfo_query(string sn, string fromIP, string toIP, string deviceID)
{

    stringstream ss;

    ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
    ss << "<Query>\r\n";
    ss << "<CmdType>DeviceInfo</CmdType>\r\n";
    ss << "<SN>" << sn << "</SN>\r\n";
    ss << "<DeviceID>" << deviceID << "</DeviceID>\r\n";
    ss << "</Query>\r\n";

    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", toIP.c_str(), fromIP.c_str(), nullptr);
    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("build request failed: {}", status);
        }
    }

    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
    }
    else
    {
        if (log_write)
        {
        spdlog::error("request Is Null!");
        }
    }
    return;
}

void Device::process_deviceinfo_control(string sn, pugi::xml_node root_node)
{
}

void Device::process_deviceinfo_query(string sn, pugi::xml_node root_node)
{
    auto deviceID = root_node.child("DeviceID");

    if (!deviceID)
    {
        if (log_write)
        {
        spdlog::error("Cannot Get The DeviceID From DeviceInfo Data!");
        }
        return;
    }

    string id = deviceID.child_value();
    if (id != basicData::comMap["sip-id"])
    {
        if (log_write)
        {
        spdlog::error("DeviceID Wrong! DeviceInfo : {}, DeviceID : {}", id, basicData::comMap["sip-id"]);
        }
        return;
    }

    stringstream ss;

    ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
    ss << "<Response>\r\n";
    ss << "<CmdType>DeviceInfo</CmdType>\r\n";
    ss << "<SN>" << sn << "</SN>\r\n";
    ss << "<DeviceID>" << id << "</DeviceID>\r\n";
    ss << "<Result>OK</Result>\r\n";
    ss << "<DeviceType>SC Server</DeviceType>\r\n";
    ss << "<Manufacturer>SC</Manufacturer>\r\n";
    ss << "<Model>SC-GB28181</Model>\r\n";
    ss << "<Firmware>20230625</Firmware>\r\n";
    ss << "<MaxCamera>" << basicData::maxCamera << "</MaxCamera>\r\n";
    ss << "<MaxAlarm>0</MaxAlarm>\r\n";
    ss << "</Response>\r\n";

    auto request = create_msg();
    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
    }
}

string Device::get_channelId_ip(string channelID)
{
    ostringstream sqlStr;
    sqlStr << "select parentId from device_channel where channelId='" << channelID << "';";

    int row = 0, column;
    char **pazResult = sqlData->querySqlData(sqlStr.str(), &row, &column);
    if (row != 1)
    {
        if (log_write)
        {
        spdlog::error("Query ChannelID {} Failed! ", channelID);
        }
        return NULL;
    }

    string deviceID = pazResult[column];
    ostringstream execStr;
    execStr << "select ip from device where deviceid='" << deviceID << "';";

    pazResult = sqlData->querySqlData(execStr.str(), &row, &column);
    if (row != 1)
    {
        if (log_write)
        {
        spdlog::error("Query ip {} from device Failed! ", deviceID);
        }
        return NULL;
    }
    return string(pazResult[column]);
}

void Device::process_recordinfo_control(string sn, pugi::xml_node root_node)
{
    return;
}

void Device::process_devicecontrol_control(string sn, pugi::xml_node root_node)
{
    if (log_write)
    {
    spdlog::info("Device Control!");
     for (auto child : root_node.children()) {
        spdlog::debug("Node: {} = {}", child.name(), child.child_value());
    }
    }
    auto deviceID = root_node.child("DeviceID");
    auto PTZCmd = root_node.child("PTZCmd");
    auto info = root_node.child("Info");
    auto ControlPriority = info.child("ControlPriority");

    if (!deviceID)
    {
        if (log_write)
        {
        spdlog::error("Cannot Get The DeviceID From DeviceInfo Data!");
        }
        return;
    }

    string ip = get_channelId_ip(deviceID.child_value());
    printf("local_ip=%s\n", ip.c_str());
    if (ip.empty())
    {
        spdlog::error("Get Device IP Failed!");
        return;
    }

    ostringstream from_url;
    ostringstream to_url;

    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-ip"] << ":" << basicData::comMap["sip-port"];
    to_url << "sip:" << deviceID.child_value() << "@" << ip;
    printf("local_device_id=%s\n", deviceID.child_value());
    stringstream ss;
    ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
    ss << "<Control>\r\n";
    ss << "<CmdType>DeviceControl</CmdType>\r\n";
    ss << "<SN>" << get_sn() << "</SN>\r\n";
    ss << "<DeviceID>" << deviceID.child_value() << "</DeviceID>\r\n";
    ss << "<PTZCmd>" << PTZCmd.child_value() << "</PTZCmd>\r\n";
    ss << "<Info>\r\n";
    ss << "<ControlPriority>" << ControlPriority.child_value() << "</ControlPriority>\r\n";
    ss << "</Info>\r\n";
    ss << "</Control>\r\n";
    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", to_url.str().c_str(), from_url.str().c_str(), nullptr);
    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("Build request failed: {}", status);
        }
        return;
    }

    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
        if (log_write)
        {
        spdlog::debug("PTZCmd Message: {}", ss.str());
        }
    }

    return;
}

void Device::process_recordinfo_query(string sn, pugi::xml_node root_node, char *body)
{
    if (log_write)
    {
    spdlog::debug("Message Body: {} ", body);
    }

    auto deviceID = root_node.child("DeviceID");

    if (!deviceID)
    {
        if (log_write)
        {
        spdlog::error("Cannot Get The DeviceID From DeviceInfo Data!");
        }
        return;
    }

    string ip = get_channelId_ip(deviceID.child_value());
    if (ip.empty())
    {
        if (log_write)
        {
        spdlog::error("Get Device IP Failed!");
        }
        return;
    }

    ostringstream from_url;
    ostringstream to_url;

    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-ip"] << ":" << basicData::comMap["sip-port"];
    to_url << "sip:" << deviceID.child_value() << "@" << ip;

    stringstream ss;
    ss << body;

    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", to_url.str().c_str(), from_url.str().c_str(), nullptr);
    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("Build request failed: {}", status);
        }
        return;
    }

    if (request != NULL)
    {
        osip_message_set_content_type(request, "Application/MANSCDP+xml");
        osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
        send_request(request);
        if (log_write)
        {
        spdlog::debug("recordinfo Message: {}", ss.str());
        }
    }
}

void Device::process_devicecontrol_query(string sn)
{
}

int Device::get_idTime_from_sql(void *sql, int column, char **value, char **name)
{
    IDTime *id_time = (IDTime *)sql;
    for (int i = 0; i < column; i++)
    {
        if (name[i] == NULL)
        {
            continue;
        }
        if (string(name[i]) == "deviceid")
        {
            id_time->id = value[i];
        }
        else if (string(name[i]) == "keepaliveTime")
        {
            id_time->time = value[i];
        }
    }
    if (log_write)
    {
    spdlog::info("GET id : {} ,keepaliveTime : {}", id_time->id, id_time->time);
    }
    return 0; // 回调函数必须返回0，否则报query aborted错误
}

// 判断注册的设备是否是超过了设置时间，如果超时，则将device_channel表的status字段设置为OFF
void Device::keepalliveTimeout_task()
{
    sqlData->changeSqlData("update device_channel set status='OFF';"); // 将状态设置为OFF

    while (true)
    {
        std::this_thread::sleep_for(std::chrono::seconds(stoi(basicData::comMap["sip-keepalive-timeout"])));

        IDTime idTime;
        sqlData->execSqlData("select deviceid,keepaliveTime from device;", NULL, (void *)&idTime);
    }
}
void Device::register_task()
{
    ostringstream from_url;
    ostringstream contact;
    ostringstream to_url;
#ifdef XINTONG
    // from_url << "sip:" << basicData::comMap["cascade-id"] << "@" << local_ip/*basicData::comMap["sip-ip"]*/ << ":" << local_port/*basicData::comMap["sip-port"]*/;
    // to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
    from_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-domain"];
    to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-domain"];
    contact << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
#else
    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-monitor-ip"] << ":" << basicData::comMap["sip-port"];
    to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
    contact << from_url.str();
#endif
   osip_message_t *register_message = nullptr;
    while (1)
    {
        eXosip_lock(sip_context);
         // clear auth
    eXosip_clear_authentication_info(sip_context);
    if (log_write)
    {
        spdlog::info("cascade-register-time-interval : {}", basicData::comMap["cascade-register-time-interval"]);
    }

        

        int register_id = eXosip_register_build_initial_register(sip_context, from_url.str().c_str(), to_url.str().c_str(),
                                                                 contact.str().c_str(), stoi(basicData::comMap["cascade-register-time-interval"]), &register_message);
        // int register_id = eXosip_register_build_initial_register(sip_context, from_url.str().c_str(), to_url.str().c_str(),
        //              contact.str().c_str(), 3600, &register_message);
        if (nullptr == register_message)
        {
            if (log_write)
            {
                spdlog::error("eXosip_register_build_initial_register failed");
            }
            return;
        }
        // else
        // {
        //     osip_free(register_message);
        // }
        dump_osip_message("注册消息体",register_message);
         eXosip_register_send_register(sip_context, register_id, register_message);
         eXosip_unlock(sip_context);
        std::this_thread::sleep_for(std::chrono::seconds(stoi(basicData::comMap["cascade-register-time-interval"]) - 2));
    }
        
}

void Device::heartbeat_task()
{

    ostringstream from_url;
    ostringstream contact;
    ostringstream to_url;

    // from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-ip"] << ":" << basicData::comMap["sip-port"];
    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["cascade-domain"];
    contact << from_url.str();
    to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];
    osip_message_t *request = nullptr;
    while (true)
    {
        
        // printf("sip-id1=%s",basicData::comMap["sip-id"].c_str());
        if (is_register)
        {
            // printf("sip-id2=%s",basicData::comMap["sip-id"].c_str());
            // stringstream ss;
            // ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\r\n";
            // ss << "<Notify>\r\n";
            // ss << "<CmdType>Keepalive</CmdType>\r\n";
            // ss << "<SN>" << get_sn() << "</SN>\r\n";
            // ss << "<DeviceID>" << basicData::comMap["sip-id"] << "</DeviceID>\r\n";
            // ss << "<Status>OK</Status>\r\n";
            // ss<<"<Info>\r\n";
            // ss<<"</Info>\r\n";
            // ss << "</Notify>\r\n";
            stringstream ss;
            ss << "<?xml version=\"1.0\" encoding=\"GB2312\"?>\n";
            ss << "<Notify>\n";
            ss << "<CmdType>Keepalive</CmdType>\n";
            ss << "<SN>" << get_sn() << "</SN>\n";
            ss << "<DeviceID>" << basicData::comMap["sip-id"] << "</DeviceID>\n";
            // ss << "<DeviceID>" << basicData::comMap["cascade-id"] << "</DeviceID>\n";
            ss << "<Status>OK</Status>\n";
            // ss<<"<Info>\n";
            // ss<<"</Info>\n";
            ss << "</Notify>\n";

            
            auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", to_url.str().c_str(), from_url.str().c_str(), nullptr);
            if (OSIP_SUCCESS != status)
            {
                if (log_write)
                {
                spdlog::error("build request failed: {}", status);
                }
            }

            if (request != NULL)
            {
                osip_message_set_content_type(request, "Application/MANSCDP+xml");
                osip_message_set_body(request, ss.str().c_str(), strlen(ss.str().c_str()));
                send_request(request);
                if (log_write)
                {
                spdlog::info("keepalive to : {},  from : {}", to_url.str(), from_url.str());
                spdlog::debug("KeepAlive Message: {}", ss.str());
                }
            }
            //osip_message_free(request);
        }

        std::this_thread::sleep_for(std::chrono::seconds(stoi(basicData::comMap["cascade-register-time-interval"])));
    }
}

osip_message_t *Device::create_msg()
{

    ostringstream from_url;
    ostringstream to_url;

    from_url << "sip:" << basicData::comMap["sip-id"] << "@" << basicData::comMap["sip-ip"] << ":" << basicData::comMap["sip-port"];
    to_url << "sip:" << basicData::comMap["cascade-id"] << "@" << basicData::comMap["cascade-ip"] << ":" << basicData::comMap["cascade-port"];

    osip_message_t *request = nullptr;
    auto status = eXosip_message_build_request(sip_context, &request, "MESSAGE", to_url.str().c_str(), from_url.str().c_str(), nullptr);
    if (OSIP_SUCCESS != status)
    {
        if (log_write)
        {
        spdlog::error("build request failed: {}", status);
        }
    }

    return request;
}

void Device::send_request(osip_message_t *request)
{
    eXosip_lock(sip_context);
    eXosip_message_send_request(sip_context, request);
    eXosip_unlock(sip_context);
}

void Device::send_response(shared_ptr<eXosip_event_t> evt, osip_message_t *msg)
{
    eXosip_lock(sip_context);
    eXosip_message_send_answer(sip_context, evt->tid, 200, msg);
    eXosip_unlock(sip_context);
}

void Device::send_response_ok(shared_ptr<eXosip_event_t> evt)
{
    auto msg = evt->request;
    eXosip_message_build_answer(sip_context, evt->tid, 200, &msg);
    send_response(evt, msg);
}

std::tuple<string, string> Device::get_cmd(const char *body)
{
    pugi::xml_document document;

    if (!document.load(body))
    {
        if (log_write)
        {
        spdlog::error("cannot parse the xml");
        }
        return make_tuple("", "");
    }

    pugi::xml_node root_node = document.first_child();

    if (!root_node)
    {
        if (log_write)
        {
        spdlog::error("cannot get root node of xml");
        }
        return make_tuple("", "");
    }

    string root_name = root_node.name();
    if ("Query" != root_name)
    {
        if (log_write)
        {
        spdlog::error("invalid query xml with root: {}", root_name);
        }
        return make_tuple("", "");
    }

    auto cmd_node = root_node.child("CmdType");

    if (!cmd_node)
    {
        if (log_write)
        {
        spdlog::error("cannot get the cmd type");
        }
        return make_tuple("", "");
    }

    auto sn_node = root_node.child("SN");

    if (!sn_node)
    {
        if (log_write)
        {
        spdlog::error("cannot get the SN");
        }
        return make_tuple("", "");
    }

    string cmd = cmd_node.child_value();
    string sn = sn_node.child_value();

    return make_tuple(cmd, sn);
}

std::tuple<string, string> Device::get_cmd_sn(pugi::xml_node root_node)
{

    auto cmd_node = root_node.child("CmdType");

    if (!cmd_node)
    {
        if (log_write)
        {
        spdlog::error("cannot get the cmd type");
        }
        return make_tuple("", "");
    }

    auto sn_node = root_node.child("SN");

    if (!sn_node)
    {
        if (log_write)
        {
        spdlog::error("cannot get the SN");
        }
        return make_tuple("", "");
    }

    string cmd = cmd_node.child_value();
    string sn = sn_node.child_value();

    return make_tuple(cmd, sn);
}
