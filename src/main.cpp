#include <string>
#include "spdlog/spdlog.h"
#include "spdlog/sinks/stdout_color_sinks.h"
#include "spdlog/sinks/basic_file_sink.h"
#include "spdlog/sinks/rotating_file_sink.h"
#include "spdlog/sinks/daily_file_sink.h"
#include "cxxopts.h"
#include "device.h"
#include "cJSON.h"
#include <pthread.h>
#include <unistd.h>
#include "SipServer.h"
#include "file.h"
#include "sql.h"

using namespace std;

#define JSON_FILE_LENG (200 * 1024) // JSON閿熶茎纭锋嫹閿熸枻鎷峰皬
#define MAX_PATH 260

// sqlite3* ppdb;  //閺佺増宓佹惔鎾冲綖閺屽嫸绱濋崗銊ョ湰娴ｈ法鏁�

pthread_t revFromIPC;	// 閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓鏂ゆ嫹IPC閿熸枻鎷稧B鍗忛敓鏂ゆ嫹閿熺绛规嫹
pthread_t sendToServer; // 閿熸枻鎷稴erver閿熸枻鎷锋敞閿熸枻鎷稧B鍗忛敓鏂ゆ嫹閿熺绛规嫹

typedef struct GBParams
{
	string server_id;	  // = "34070000002000000001";//閿熸枻鎷烽敓鏂ゆ嫹骞冲彴閿熸枻鎷稩D閿熸枻鎷穡vp閿熸枻鎷穝ip.id鍊奸敓鏂ゆ嫹
	string server_ip;	  // = "192.168.50.100";//閿熸枻鎷烽敓鏂ゆ嫹骞冲彴閿熸枻鎷稩P閿熸枻鎷穡vp閿熸枻鎷穝ip.ip閿熸枻鎷�
	int server_port;	  // = 5061;//閿熸枻鎷烽敓鏂ゆ嫹骞冲彴閿熶茎绔彛鍙凤綇鎷穡vp閿熸枻鎷穝ip.port)
	string device_id;	  // = "34030000002000000001";//閿熷€熷ID閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓閾扮》鎷烽敓鍊熷閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷峰钩鍙版椂閿熸枻鎷烽敓鏂ゆ嫹璋嬮敓鏂ゆ嫹
	string device_domain; // = "3403000000";//閿熷€熷閿熸枻鎷�
	string device_ip;	  // = "192.168.50.130";//閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓鍊熷閿熸枻鎷稩P閿熸枻鎷穡vp閿熸枻鎷穝ip.ip閿熸枻鎷�
	int device_port;	  // = 5069;//閿熷壙鍑ゆ嫹閿熸枻鎷烽敓鏂ゆ嫹閿熶茎纭锋嫹閿熸枻鎷烽敓鍓垮尅鎷�
	string device_num;	  // = "31011500991320000046";//閿熷€熷閿熸枻鎷风墰閿熸枻鎷锋湐閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽€氶敓鏂ゆ嫹閿熸枻鎷烽敓锟�
	string username;	  // = "admin";//閿熷壙鍑ゆ嫹閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓鐭紮鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓璇紝閿熷€熶繚璇侀敓閾扮》鎷烽敓鏂ゆ嫹閿熸枻鎷穝erver閿熼叺纭锋嫹閿熸枻鎷峰钩鍙伴敓鏂ゆ嫹鍚�
	string password;	  // = "zx123456";
	string manufacture;	  // = "SC";//閿熸枻鎷烽敓鏂ゆ嫹閿熸枻鎷烽敓鏂ゆ嫹,閿熸枻鎷烽敓鏂ゆ嫹閿熻В瀹氶敓鏂ゆ嫹
} gbParams;

void *revIPCSip(void *arg)
{
	while (1)
	{
		spdlog::info("revIPCSip keepalive!");
		sleep(5 * 60);
	}
}

void *sendServerSip(void *arg)
{
	gbParams *gb = (gbParams *)arg;
	string filepath = "/home/hjm/gb28181/GB28181-Server/samples/a.h264";
	auto device = shared_ptr<Device>(
		new Device(gb->server_id, gb->server_ip, gb->server_port,
				   gb->device_id, gb->username, gb->password, gb->device_port, gb->manufacture,
				   gb->device_num, gb->device_domain, filepath));
	device->start();
}

int parserIniFile(gbParams *gb)
{

	std::string strIniPath = "GB28181.json";
	FILE *fp = fopen(strIniPath.c_str(), "r");

	if (NULL == fp)
	{
		spdlog::info("Json Init File Open Failed!{}  ", strIniPath.c_str());
		return -1;
	}

	char *buf = NULL;
	buf = (char *)malloc(JSON_FILE_LENG);
	if (NULL != buf)
	{
		int numread;
		numread = fread(buf, 1, JSON_FILE_LENG, fp);
		spdlog::info("Read Num : {}", numread);
	}
	else
	{
		spdlog::info("Parameter Read Failed!");
		fclose(fp);
		return -1;
	}

	cJSON *root = cJSON_Parse(buf);
	if (!root)
	{
		spdlog::info("JSON Parse Failed! {}", cJSON_GetErrorPtr());
		fclose(fp);
		free(buf);
		return -1;
	}

	gb->manufacture = "SC";

	cJSON *deal = cJSON_GetObjectItem(root, "deal");
	cJSON *userName = cJSON_GetObjectItem(root, "userName");
	cJSON *userPwd = cJSON_GetObjectItem(root, "userPwd");

	gb->username = userName->valuestring;
	gb->password = userPwd->valuestring;

	cJSON *platform = cJSON_GetObjectItem(root, "platform");
	cJSON *platform_id = cJSON_GetObjectItem(platform, "platform_id");
	cJSON *platform_port = cJSON_GetObjectItem(platform, "platform_port");
	cJSON *platform_ip = cJSON_GetObjectItem(platform, "platform_ip");

	gb->server_id = platform_id->valuestring;
	gb->server_port = platform_port->valueint;
	gb->server_ip = platform_ip->valuestring;
	spdlog::info("server_port : {}", gb->server_port);

	cJSON *local = cJSON_GetObjectItem(root, "Local");
	cJSON *local_id = cJSON_GetObjectItem(local, "local_id");
	cJSON *local_domain = cJSON_GetObjectItem(local, "local_domain");
	cJSON *local_port = cJSON_GetObjectItem(local, "local_port");
	cJSON *local_ip = cJSON_GetObjectItem(local, "local_ip");

	gb->device_id = local_id->valuestring;
	gb->device_domain = local_domain->valuestring;
	gb->device_ip = local_ip->valuestring;
	gb->device_port = local_port->valueint;
	spdlog::info("device_port : {}", gb->device_port);

	cJSON *local_number = cJSON_GetObjectItem(local, "local_number");
	gb->device_num = local_number->valuestring;

	spdlog::info("Parser Init End!");

	fclose(fp);
	free(buf);
	return 0;
}

int main(int argc, const char *argv[])
{

	if (access("/data/app/SCGBServer/configFile", F_OK) == -1)
	{
		printf("-----------make_dir----------\n");
		system("mkdir -p /data/app/SCGBServer/configFile/");
		system("chmod 777 /data/app/SCGBServer -R");
		system("cp ./config.json /data/app/SCGBServer/configFile/");
		system("chmod 777 /data/app/SCGBServer -R");
	}
	else
	{
		printf("-----------ok_dir----------\n");
	}

	File_basic fb;
	if (fb.parseFile() == false)
	{
		return 0;
	}
	if (0 == basicData::comMap["log-enable"].compare("true"))
	{

		auto logLevel = stoi(basicData::comMap["log-level"]);
		auto max_size = stoi(basicData::comMap["log-maxSize"]) * 1024;
		auto max_files = stoi(basicData::comMap["log-maxRotated"]);

		// 閸掓稑缂撻幒褍鍩楅崣鎷岀翻閸戠儤妫╄箛妤勵唶瑜版洖娅�
		auto consoleSink = std::make_shared<spdlog::sinks::stdout_color_sink_mt>();
		std::make_shared<spdlog::logger>("console", consoleSink);

		// 閸掓稑缂撻弬鍥︽鏉堟挸鍤弮銉ョ箶鐠佹澘缍嶉崳锟�
		auto fileSink = std::make_shared<spdlog::sinks::basic_file_sink_mt>("logs/bSS.log");
		std::make_shared<spdlog::logger>("file", fileSink);

		// 鐏忓棙甯堕崚璺哄酱閸滃本鏋冩禒鑸垫）韫囨顔囪ぐ鏇炴珤濞ｈ濮為崚鏉款槻閸氬牊妫╄箛妤勵唶瑜版洖娅掓稉锟�
		spdlog::sinks_init_list sinks = {consoleSink, fileSink};
		auto multiLogger = std::make_shared<spdlog::logger>("multi_logger", sinks.begin(), sinks.end());

		// 鐠佸墽鐤嗘妯款吇閺冦儱绻旂拋鏉跨秿閸ｃ劋璐熸径宥呮値閺冦儱绻旂拋鏉跨秿閸ｏ拷
		spdlog::set_default_logger(multiLogger);

		// 鐠佸墽鐤嗛弮銉ョ箶缁狙冨焼
		spdlog::set_level((spdlog::level::level_enum)logLevel);

		// 鐠佸墽鐤嗛弮銉ョ箶濞戝牊浼呴惃鍕壐瀵拷
		spdlog::set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%l] %v");

		// 鐠佸墽鐤嗛弮銉ョ箶閸楁洑閲滈弬鍥︽閺堚偓婢堆冪摟閼哄倹鏆� max_size閿涘湣B閿涘鎷� 閺堚偓婢堆勬瀮娴犳湹閲滈弫鐧縜x_files
		spdlog::rotating_logger_mt("logger", "logs/bSS.log", max_size, max_files);

		// 閸掗攱鏌婇獮璺哄彠闂傤厽澧嶉張澶嬫）韫囨顔囪ぐ鏇炴珤
		// spdlog::drop_all();
	}
	else
	{
		spdlog::info("Set Log Error! {}", basicData::comMap["log-enable"]);
	}

	auto device = shared_ptr<Device>(new Device());
	device->start();
}
