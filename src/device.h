#ifndef DEVICE_INCLUDE
#define DEVICE_INCLUDE

#include <string>
#include <tuple>
#include <memory>

#include "common.h"
#include "sql.h"

#include "pugixml.hpp"
#include "eXosip2/eXosip.h"
#include "load_h264.h"
#include "curl/curl.h"

using namespace std;

#define RTPPORT 10000
//#define XINTONG

typedef struct ipPort
{
    string ip;
    string port;
}IPPort;

typedef struct idTime
{
    string id;
    string time;
}IDTime;

typedef struct sipInfo
{
    string id;
    osip_message_t * msg; 
    sipInfo* pNext;
}sipInfoNode;

class Device {
public:
    Device(){ 
        sqlData = new sql(); 
        is_register = false;
        is_running = false;
        sip_context = nullptr;
		is_pushing = false;
        local_ip = string(128, '0');

        curl = curl_easy_init();
		if(!curl)
		{
			curl = nullptr;
			spdlog::error("curl Init Failed!");
		}
    }

    Device(string server_sip_id, string server_ip, int server_port,
            string device_sip_id, string username, string password,
            int local_port,
            string manufacture,
            string device_num,
            string domain,
            string filepath): 
            server_sip_id(server_sip_id), 
            server_ip(server_ip),
            server_port(server_port),
            device_sip_id(device_sip_id),
            username(username),
            password(password),
            local_port(local_port),
            manufacture(manufacture),
            device_num(device_num),
            domain(domain),
            filepath(filepath) {
        sip_context = nullptr;
        is_running = false;
        is_register = false;
		is_pushing = false;
        local_ip = string(128, '0');
		sumNum = 0;

		curl = curl_easy_init();
		if(!curl)
		{
			curl = nullptr;
			printf("curl Init Failed!");
		}
    //    load(filepath.c_str());
    }

    ~Device(){}

    void start();

    void stop();

    //十进制整数转十六进制字符串
    string decimal_to_hex(long long decimal);
    
    long long HexToDecimal(string hex);

    void response_register(shared_ptr<eXosip_event_t> evtp);

    void response_message_answer(shared_ptr<eXosip_event_t> evtp,int code);

	void response_register_401unauthorized(shared_ptr<eXosip_event_t> evtp);

    void message_deal(shared_ptr<eXosip_event_t> evtp);

    void message_control_deal(pugi::xml_node root_node);

    void message_query_deal(pugi::xml_node root_node, char * body);

    void message_response_deal(pugi::xml_node root_node, char* parentID=nullptr, char* body=nullptr);
    
    void message_notify_deal(pugi::xml_node root_node);

	void sip_print(shared_ptr<eXosip_event_t> evtp);

    void message_invite_deal(shared_ptr<eXosip_event_t> evtp);

    string message_invite_get_ssrc(shared_ptr<eXosip_event_t> evtp);

    string message_invite_get_line(shared_ptr<eXosip_event_t> evtp, char* c);

	osip_message_t* invite_200OK(shared_ptr<eXosip_event_t> evtp);
	
	void dump_request(shared_ptr<eXosip_event_t> evtp);

	void dump_response(shared_ptr<eXosip_event_t> evtp);
	
	void response_invite_ack(shared_ptr<eXosip_event_t> evtp);

    int request_invite_playback(shared_ptr<eXosip_event_t> evtp, const char *device, const char* channelID, const char *userIp, int userPort);
	
	int request_invite(const char *device, const char *userIp, int userPort, string ssrc);
	
	int video_invite_answer(const char *device, const char *userIp, int userPort,shared_ptr<eXosip_event_t> evtp);

    void process_request();

    void process_catalog_query( string sn, pugi::xml_node root_node );

    void process_catalog_control( string sn, pugi::xml_node root_node );

    int get_idTime_from_sql(void * sql, int column, char** value, char ** name);
    void dump_osip_message(char* info,osip_message *message);
//    int get_IPPort_from_sql(void * sql, int column, char** value, char ** name);

	void catalog_query(string sn, string fromIP, string toIP, string deviceID);

    void process_deviceinfo_query(string sn, pugi::xml_node root_node);

    void process_deviceinfo_control(string sn, pugi::xml_node root_node);

    void process_deviceinfo_deal(pugi::xml_node  root_node );

    void process_catalog_deal(string sn, pugi::xml_node  root_node, char* parentID = nullptr);

    void process_devicecontrol_deal(string sn);

    void process_recordinfo_deal(string sn, char* body);

    void process_devicestatus_deal(string sn);

	void deviceinfo_query(string sn, string fromIP, string toIP, string deviceID);

    void process_devicestatus_query(string sn);

    void process_devicestatus_control(string sn);

    void process_devicecontrol_query(string sn);

    void process_recordinfo_query(string sn, pugi::xml_node root_node, char* body);

    void process_devicecontrol_control(string sn, pugi::xml_node root_node);

    void process_recordinfo_control(string sn, pugi::xml_node root_node);

    string get_channelId_ip(string channelID);

    void keepalliveTimeout_task();

    void heartbeat_task();
    void register_task();

    void send_request(osip_message_t * request);
	
    void send_bye_toIPC(shared_ptr<eXosip_event_t> evt);

    void send_response(shared_ptr<eXosip_event_t> evt, osip_message_t * msg);

    osip_message_t * create_msg();

    void send_response_ok(shared_ptr<eXosip_event_t> evt);

    std::tuple<string, string> get_cmd(const char * body);
	
	std::tuple<string, string> get_cmd_sn(pugi::xml_node root_node);

    void push_rtp_stream();

public:

    string server_sip_id;
    string server_ip;
    int server_port;
    string device_sip_id;
    string username;
    string password;
    string local_ip;
    int local_port;

    string manufacture;
    string rtp_ip;
    int rtp_port;
    string rtp_protocol;

	string device_num;
	string domain;
    string filepath;

private:
    sql *sqlData;

    sipInfoNode* sipHead;

    eXosip_t* sip_context;
	
	osip_message_t * invite_answer_msg;// = NULL;

	
    bool is_running;
    bool is_register;
    bool is_pushing;

    string from_sip;    //--
    string to_sip;      //--
    string ssrc;

	CURL *curl;
    CURLcode res;

	string ipc_ip;
	int ipc_port;
	string ipc_id;
	string ipc_domain;
	int reptid;
	int sumNum;
	
	int call_id, dialog_id, tran_id;
	
    int sockfd;
    int bind();
    void send_network_packet(const char * data, int length);
};

#endif
