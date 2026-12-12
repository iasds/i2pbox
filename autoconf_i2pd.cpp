#include<iostream>
#include<sstream>
#include<map>
#include<string>
#include<fstream>
#include<limits>
#include<regex>
#include "common/secure_file.hpp"

#define CIN_CLEAR std::cin.clear(); std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
#define HTTP_SUPPORTS_LANGUAGE "german, italian, polish, portuguese, russian, spanish, turkish, turkmen, ukrainian, uzbek"
namespace AutoConf {
	// set to true when stdin is exhausted; all input loops must bail out
	bool g_eof = false;
	//
	namespace Regexps {
			//const std::regex port("\\d{1,5}");
			std::regex path(R"([a-zA-Z0-9_\.\/\\]+)"); // (\w|\.|\\|\/)+
			//std::regex proxy("\\w+:\\/\\/(\\w|\\d|\\.|\\-)+\\:\\d+");
			std::regex any(".*");

	}
namespace PreInitConfigs {
	constexpr const char * yggOnlyConf = "ipv4=false\r\n"
										"ipv6=false\r\n"
										"ntcp2.enabled=false\r\n"
										"ssu2.enabled=false\r\n"
										"meshnets.yggdrasil=true\r\n";
}

//	Texts
using AsksT = std::map<std::string, std::string>;
const std::map<std::string, AsksT> Texts = // maybe vector better
	{
		{"ru", {
			       {"WelcomeText","Привет. Выбери тип конфига\r\n1 - клирнет\r\n2 - только yggdrasil"},
				   // Without section
				   {"TunConfYN", "Использовать другой путь для туннелей?"},
				   {"TunConf", "Введите путь для туннелей"},
				   {"TunnelsDirYN", "Использовать другой путь для папки туннелей?"},
				   {"TunnelsDir","Введите путь для папки с туннелями"},
				   {"certsdirYN", "Использовать другой путь для папки с сертификатами?"},
				   {"certsdir", "Введите путь для папки с сертификатами"},
				   {"pidfileYN","использовать другой путь для PID файла?"},
				   {"pidfile", "Введите путь для pidfile"},
				   {"logYN","Нужно ли изменить путь лога?"},
				   {"log", "Введите тип лога(file,stdout,syslog)"},
				   {"logfileYN","Нужно ли изменить путь logfile?"},
				   {"logfile", "Введите путь logfile"},
				   {"loglevelYN","Нужно ли изменить стандартный уровень логирования?"},
				   {"loglevel","Введите уровень лога(warn,info,none,critical,error,debug)"},
				   {"logCFLYN", "Использовать полный CFL-форму даты в логах? ПО умолчанию только время"},
				   {"daemonYN", "Использовать режим демона?"},
				   {"FamilyUsing", "Введите название фамилии или -"},
				   //TODO: an another
				   {"UseIPv6", "Использовать ipv6?"},
				   {"UseIPv4", "Использовать ipv4?"},
   				   {"BeFloodfillYN", "Быть флудфиллом?"},
				   {"NoTransitYN", "Отключить транзит? (это уменьшит анонимность)"},
				   {"Bandwidth", "Напиши пропускную способность (- для по умолчанию) [L-32kbs,O-256kbs,P-2048kbs,X-unlimited]"},
				   {"Share", "Процент шары (- для по умолчанию) [0-100]"},
				   //
				   {"NTCPEnabledYN", "Использовать NTCP?"},
				   {"NTCPPublishedYN", "Опубликовать IP В NTCP?"},
				   {"NTCPPPort", "NTCP Порт. Либо - для пропуска"},
				   {"NTCPPProxy", "NTCP Proxy, пример (socks://localhost:4545)  или - для по умолчанию (неиспользуется)"},
				   {"SSUEnabledYN", "Использовать SSU?"},
				   {"SSUPPort", "SSU Порт. Либо - для пропуска"},
				   {"SSUProxy", "SSU Proxy, пример (socks://localhost:4545)  или - для по умолчанию (неиспользуется)"},
				   {"HTTPLang", "Выбрите язык веб-интерфейса, либо - для опции по умолчанию (" HTTP_SUPPORTS_LANGUAGE ")" }
		       }},
		{"en", {
		       		{"WelcomeText","Hello. Select type of config\r\n1 - clearnet\r\n2 - only yggdrasil"},
			        {"TunConfYN", "Use a different path for tunnels?"},
					{"TunConf", "Enter path for tunnels"},
					{"TunnelsDirYN", "Use a different path for the tunnels folder?"},
					{"TunnelsDir", "Enter path for the tunnels folder"},
					{"certsdirYN", "Use a different path for the certificates folder?"},
					{"certsdir", "Enter path for the certificates folder"},
					{"pidfileYN", "Use a different path for the PID file?"},
					{"pidfile", "Enter path for pidfile"},
					{"logYN", "Do you need to change the log path?"},
					{"log", "Enter log type (file, stdout, syslog)"},
					{"logfileYN", "Do you need to change the logfile path?"},
					{"logfile", "Enter path for logfile"},
					{"loglevelYN", "Do you need to change the default log level?"},
					{"loglevel", "Enter log level (warn, info, none, critical, error, debug)"},
					{"logCFLYN", "Use full CFL format for date in logs? Default is only time."},
					{"daemonYN", "Use daemon mode?"},
					{"FamilyUsing", "Enter your netfamily or just hit -."},
				   //TODO: an another
					{"UseIPv6", "Use ipv6?"},
					{"UseIPv4", "Use ipv4?"},
					{"BeFloodfillYN", "Be a floodfill?"},
					{"NoTransitYN", "Disable transit? (this will reduce anonymity)"},
					{"Bandwidth", "Write bandwidth (- for default) [L-32kbs,O-256kbs,P-2048kbs,X-unlimited]"},
					{"Share", "Share percents (- for default) [0-100]"},
					{"HTTPLang", "Select Web-interface language or - for default (" HTTP_SUPPORTS_LANGUAGE ")" },
				//
					{"NTCPEnabledYN", "Use NTCP?"},
					{"NTCPPublishedYN", "Publish IP in NTCP?"},
					{"NTCPPPort", "NTCP Port or - for auto port (random)"},
					{"NTCPPProxy", "NTCP Proxy, example (socks://localhost:4545) or - for default"},
					{"SSUEnabledYN", "Use SSU?"},
				   {"SSUPPort", "SSU Port or - for auto port (random)"},
				   {"SSUProxy", "SSU Proxy, example (socks://localhost:4545) or - for default"}

		       }}	
	};

// Functions
bool AskYN(void) noexcept {
	while (true) {
		std::string answ;
		std::cout << " ? (y/n) ";
		if (!(std::cin >> answ)) {
			g_eof = true;
			return false;
		}
		CIN_CLEAR;
		// Compare whole tokens: Cyrillic letters are multi-byte in UTF-8, so
		// reading a single char could never match 'д'/'н' and silently
		// desynchronised the Russian questionnaire.
		if (answ == "y" || answ == "Y" || answ == "д" || answ == "Д")
			return true;
		if (answ == "n" || answ == "N" || answ == "н" || answ == "Н")
			return false;
	}
}
std::string GetLanguage(void) noexcept {
	while (true) {
		std::string lang;
		std::cout << "Language/Язык:\r\nru - русский\r\nen - английский\r\n";
		if (!(std::cin >> lang)) {
			g_eof = true;
			return "en";
		}
		CIN_CLEAR;
		if (Texts.find(lang) != Texts.end()) {
			return lang;
		}
		std::cerr << "Not correct language, try again" << std::endl;
	}
}

bool IsOnlyYggdrasil(const std::string & lang) noexcept {
	while (true) {
		unsigned short answ = 0;
		std::cout << AutoConf::Texts.at(lang).at("WelcomeText") << std::endl;
		if (!(std::cin >> answ)) {
			g_eof = true;
			return false;
		}
		CIN_CLEAR;
		switch(answ) {
			case 1: return false;
			case 2: return true;
		}
	}
}

}

int tool_autoconf_i2pd(int argc, char *argv[]) {
	// -o <file>: write the generated config straight to <file> instead of
	// prompting for a file name at the end. Scripted runs need this because
	// the save-name prompt swallows the next queued stdin answer otherwise
	// (which is how configs ended up in files literally called "4").
	std::string outFileName;
	bool outFileGiven = false;
	for (int i = 1; i < argc; ++i) {
		const std::string arg(argv[i]);
		if (arg == "-h" || arg == "--help") {
			std::cout << "Usage: i2pbox autoconf_i2pd [-o output.conf]\n"
				<< "Interactive i2pd.conf generator; answers are read from stdin.\n"
				<< "  -o file   write the config to file instead of prompting for a name;\n"
				<< "            refuses to overwrite an existing file\n";
			return 0;
		} else if (arg == "-o") {
			if (++i >= argc) {
				std::cerr << "-o requires a file name" << std::endl;
				return 1;
			}
			outFileName = argv[i];
			outFileGiven = true;
		} else {
			std::cerr << "unknown argument: " << arg << std::endl;
			return 1;
		}
	}
	std::cout << "https://i2pd.readthedocs.io/en/latest/user-guide/configuration/\r\nhttps://github.com/PurpleI2P/i2pd/blob/openssl/contrib/i2pd.conf\r\n";
	std::ostringstream conf;
	auto lang = AutoConf::GetLanguage();
	if (AutoConf::g_eof) return 1;
	auto isOnlyYgg = AutoConf::IsOnlyYggdrasil(lang);
	if (AutoConf::g_eof) return 1;
	if (isOnlyYgg) {
		#ifndef _WIN32
			conf << "daemon=true\r\n";
		#endif		
		conf << AutoConf::PreInitConfigs::yggOnlyConf;
	} else {
			// Asks
			using namespace AutoConf;
			[](std::ostringstream &conf, const std::string &lang) {
				#define ASKYN_MACRO(A,B,C, REGEX) { \
					std::cout << AutoConf::Texts.at(lang).at(A); \
					if(AskYN()) { \
								while(1) {\
								std::cout << AutoConf::Texts.at(lang).at(B) << "\r\n"; \
								std::string inp; \
								if (!(std::cin >> inp)) { AutoConf::g_eof = true; break; } \
								CIN_CLEAR; \
									std::smatch bmatch;\
									std::regex_match(inp, bmatch, REGEX);\
									if (bmatch.length() > 0) {\
										conf << C "=" << inp << "\r\n"; \
										break;\
									}else {std::cerr<<"No correct input"<<std::endl;}\
								} \
					}\
				};
				ASKYN_MACRO("TunConfYN","TunConf","tunconf", AutoConf::Regexps::path);
				ASKYN_MACRO("TunnelsDirYN","TunnelsDir","tunnelsdir",AutoConf::Regexps::path);
				ASKYN_MACRO("certsdirYN","certsdir","certsdir",AutoConf::Regexps::path);
				ASKYN_MACRO("pidfileYN","pidfile","pidfile",AutoConf::Regexps::path);
				//ASKYN_MACRO("logYN","log","log",AutoConf::Regexps::any);
				ASKYN_MACRO("loglevelYN","loglevel","loglevel",AutoConf::Regexps::any); // TODO: word type
				#define ASK_BOOL(A,B) { \
					std::cout << AutoConf::Texts.at(lang).at(A) << std::endl; \
					bool v = AskYN();\
					conf << B "=" << (v ? "true":"false") << "\r\n";\
				}
				ASK_BOOL("UseIPv6", "ipv6");
				ASK_BOOL("UseIPv4", "ipv4");
				ASK_BOOL("logCFLYN", "logclftime");
				ASK_BOOL("daemonYN", "daemon");
				// TODO: - to constexpr or just const and use this const in text formating
				#define ASK_TEXT(A, B) {\
					std::cout << AutoConf::Texts.at(lang).at(A) << std::endl;\
					std::string inp; if (!(std::cin >> inp)) { AutoConf::g_eof = true; } \
					else { CIN_CLEAR; if (inp != "-") { conf << B "=" << inp << "\r\n"; } }\
				}
				ASK_TEXT("FamilyUsing","family");
				ASK_BOOL("BeFloodfillYN", "floodfill");
				ASK_BOOL("NoTransitYN", "notransit");
				ASK_TEXT("Bandwidth","bandwidth");
				ASK_TEXT("Share","share");
				///// With sections
				conf << "[ntcp2]\r\n";
				std::cout << AutoConf::Texts.at(lang).at("NTCPEnabledYN") << std::endl;
				bool ntcpEnabled = AutoConf::AskYN();
				conf << "enabled=" << (ntcpEnabled ? "true" : "false") << "\r\n";
				if (ntcpEnabled)
				{
					// only ask for published/port/proxy when NTCP is enabled
					std::cout << AutoConf::Texts.at(lang).at("NTCPPublishedYN") << std::endl;
					bool published = AutoConf::AskYN();
					conf << "published=" << (published ? "true" : "false") << "\r\n";
					std::cout << AutoConf::Texts.at(lang).at("NTCPPPort") << std::endl;
					std::string inp;
					if (!(std::cin >> inp)) { AutoConf::g_eof = true; return 1; }
					CIN_CLEAR;
					if (inp != "-") conf << "port=" << inp << "\r\n";
					std::cout << AutoConf::Texts.at(lang).at("NTCPPProxy") << std::endl;
					if (!(std::cin >> inp)) { AutoConf::g_eof = true; return 1; }
					CIN_CLEAR;
					if (inp != "-") conf << "proxy=" << inp << "\r\n";
				}
				conf << "[ssu2]\r\n";
				std::cout << AutoConf::Texts.at(lang).at("SSUEnabledYN") << std::endl;
				bool ssuEnabled = AutoConf::AskYN();
				conf << "enabled=" << (ssuEnabled ? "true" : "false") << "\r\n";
				if (ssuEnabled)
				{
					// only ask for port/proxy when SSU is enabled
					std::cout << AutoConf::Texts.at(lang).at("SSUPPort") << std::endl;
					std::string inp;
					if (!(std::cin >> inp)) { AutoConf::g_eof = true; return 1; }
					CIN_CLEAR;
					if (inp != "-") conf << "port=" << inp << "\r\n";
					std::cout << AutoConf::Texts.at(lang).at("SSUProxy") << std::endl;
					if (!(std::cin >> inp)) { AutoConf::g_eof = true; return 1; }
					CIN_CLEAR;
					if (inp != "-") conf << "proxy=" << inp << "\r\n";
				}
				conf << "[http]\r\n";
				ASK_TEXT("HTTPLang", "lang");
				#undef ASK_TEXT
				#undef ASK_BOOL
				#undef ASKYN_MACRO

				return 0;
			}(conf, lang);
	}
	// Answers ran out before the questionnaire finished: the config is
	// incomplete. Fail instead of silently saving a half-filled config with
	// a lying exit code.
	if (AutoConf::g_eof) {
		std::cerr << "input ended before the configuration was complete; nothing saved" << std::endl;
		return 1;
	}
	std::cout << "Config: " << std::endl;
	std::cout << conf.str() << std::endl;
	if (!outFileGiven) {
		//TODO: To Constexpr
		std::cout << "Save File: (\"i2pd_.conf\"):";
		std::cin.clear();
		std::getline(std::cin, outFileName);
		if (!std::cin) {
			std::cerr << "no output file name available; nothing saved" << std::endl;
			return 1;
		}
		//TODO: to constxpr
		if (outFileName.length() == 0) outFileName = "i2pd_.conf";
	}
	if (i2pbox::FileExists(outFileName)) {
		std::cerr << "refusing to overwrite existing file " << outFileName << std::endl;
		return 1;
	}
	std::ofstream confFile(outFileName);
	confFile << conf.str();
	confFile.close();
	if (!confFile) {
		std::cerr << "Failed to write config to " << outFileName << std::endl;
		return 1;
	}
	return 0;
}

