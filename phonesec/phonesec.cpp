#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <chrono>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <map>
#include <cstring>
#include <ctime>

// Network headers
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/time.h>

using namespace std;

// ============= COLOR CODES =============
#define RESET   "\033[0m"
#define RED     "\033[31m"
#define GREEN   "\033[32m"
#define YELLOW  "\033[33m"
#define BLUE    "\033[34m"
#define MAGENTA "\033[35m"
#define CYAN    "\033[36m"
#define BOLD    "\033[1m"

// ============= PORT SCANNER =============

class PortScanner {
private:
    mutex mtx;
    vector<int> openPorts;
    int scannedCount = 0;
    int totalPorts = 0;
    
public:
    struct PortInfo {
        int port;
        string service;
        string description;
        string risk;
    };
    
    // Common ports and services
    static string getServiceName(int port) {
        static const map<int, pair<string, string>> services = {
            {21, {"FTP", "File Transfer - Often vulnerable"}},
            {22, {"SSH", "Secure Shell - Check for weak passwords"}},
            {23, {"Telnet", "Unencrypted - HIGH RISK"}},
            {25, {"SMTP", "Email - Check for open relay"}},
            {53, {"DNS", "Domain Name System"}},
            {80, {"HTTP", "Web Server - Unencrypted"}},
            {110, {"POP3", "Email - Unencrypted"}},
            {143, {"IMAP", "Email - Unencrypted"}},
            {443, {"HTTPS", "Secure Web Server"}},
            {445, {"SMB", "File Sharing - Often exploited"}},
            {3306, {"MySQL", "Database - Check credentials"}},
            {3389, {"RDP", "Remote Desktop - Check security"}},
            {5432, {"PostgreSQL", "Database"}},
            {5900, {"VNC", "Remote Desktop - Often weak"}},
            {6379, {"Redis", "Database - Check auth"}},
            {8080, {"HTTP-Proxy", "Web Proxy/Alternative HTTP"}},
            {8443, {"HTTPS-Alt", "Alternative HTTPS"}},
            {27017, {"MongoDB", "Database - Check auth"}}
        };
        
        auto it = services.find(port);
        if(it != services.end()) {
            return it->second.first;
        }
        return "Unknown";
    }
    
    static string getServiceDescription(int port) {
        static const map<int, pair<string, string>> services = {
            {21, {"FTP", "File Transfer - Often vulnerable"}},
            {22, {"SSH", "Secure Shell - Check for weak passwords"}},
            {23, {"Telnet", "Unencrypted - HIGH RISK"}},
            {25, {"SMTP", "Email - Check for open relay"}},
            {53, {"DNS", "Domain Name System"}},
            {80, {"HTTP", "Web Server - Unencrypted"}},
            {110, {"POP3", "Email - Unencrypted"}},
            {143, {"IMAP", "Email - Unencrypted"}},
            {443, {"HTTPS", "Secure Web Server"}},
            {445, {"SMB", "File Sharing - Often exploited"}},
            {3306, {"MySQL", "Database - Check credentials"}},
            {3389, {"RDP", "Remote Desktop - Check security"}},
            {5432, {"PostgreSQL", "Database"}},
            {5900, {"VNC", "Remote Desktop - Often weak"}},
            {6379, {"Redis", "Database - Check auth"}},
            {8080, {"HTTP-Proxy", "Web Proxy/Alternative HTTP"}},
            {8443, {"HTTPS-Alt", "Alternative HTTPS"}},
            {27017, {"MongoDB", "Database - Check auth"}}
        };
        
        auto it = services.find(port);
        if(it != services.end()) {
            return it->second.second;
        }
        return "Unknown service";
    }
    
    static string getRiskLevel(int port) {
        static const vector<int> highRisk = {21, 23, 445, 3389, 5900};
        static const vector<int> mediumRisk = {22, 80, 3306, 5432, 6379, 27017};
        
        if(find(highRisk.begin(), highRisk.end(), port) != highRisk.end()) {
            return "HIGH";
        }
        if(find(mediumRisk.begin(), mediumRisk.end(), port) != mediumRisk.end()) {
            return "MEDIUM";
        }
        return "LOW";
    }
    
    bool scanPort(const string& host, int port, int timeout_ms = 500) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if(sock < 0) return false;
        
        // Set non-blocking
        fcntl(sock, F_SETFL, O_NONBLOCK);
        
        struct sockaddr_in server;
        server.sin_family = AF_INET;
        server.sin_port = htons(port);
        
        // Resolve hostname
        struct hostent* he = gethostbyname(host.c_str());
        if(!he) {
            close(sock);
            return false;
        }
        
        memcpy(&server.sin_addr, he->h_addr_list[0], he->h_length);
        
        // Try to connect
        connect(sock, (struct sockaddr*)&server, sizeof(server));
        
        // Wait for connection
        fd_set fdset;
        struct timeval tv;
        FD_ZERO(&fdset);
        FD_SET(sock, &fdset);
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        
        bool isOpen = false;
        if(select(sock + 1, NULL, &fdset, NULL, &tv) > 0) {
            int so_error;
            socklen_t len = sizeof(so_error);
            getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &len);
            isOpen = (so_error == 0);
        }
        
        close(sock);
        return isOpen;
    }
    
    void scanPortWorker(const string& host, int port) {
        if(scanPort(host, port)) {
            lock_guard<mutex> lock(mtx);
            openPorts.push_back(port);
        }
        
        lock_guard<mutex> lock(mtx);
        scannedCount++;
        
        // Progress indicator
        if(scannedCount % 100 == 0 || scannedCount == totalPorts) {
            cout << "\rScanned: " << scannedCount << "/" << totalPorts 
                 << " ports... " << flush;
        }
    }
    
    vector<PortInfo> scanRange(const string& host, int startPort, int endPort, int threads = 50) {
        cout << CYAN << "\n[*] Starting port scan on " << host << RESET << endl;
        cout << "[*] Port range: " << startPort << "-" << endPort << endl;
        cout << "[*] Using " << threads << " threads" << endl << endl;
        
        openPorts.clear();
        scannedCount = 0;
        totalPorts = endPort - startPort + 1;
        
        vector<thread> workers;
        int portsPerThread = (totalPorts + threads - 1) / threads;
        
        auto startTime = chrono::steady_clock::now();
        
        for(int t = 0; t < threads; t++) {
            int start = startPort + (t * portsPerThread);
            int end = min(start + portsPerThread - 1, endPort);
            
            if(start > endPort) break;
            
            workers.push_back(thread([this, host, start, end]() {
                for(int port = start; port <= end; port++) {
                    scanPortWorker(host, port);
                }
            }));
        }
        
        for(auto& worker : workers) {
            worker.join();
        }
        
        auto endTime = chrono::steady_clock::now();
        auto duration = chrono::duration_cast<chrono::seconds>(endTime - startTime);
        
        cout << "\n\n" << GREEN << "[+] Scan completed in " << duration.count() 
             << " seconds" << RESET << endl;
        cout << GREEN << "[+] Found " << openPorts.size() << " open ports" << RESET << endl << endl;
        
        // Sort and create results
        sort(openPorts.begin(), openPorts.end());
        
        vector<PortInfo> results;
        for(int port : openPorts) {
            PortInfo info;
            info.port = port;
            info.service = getServiceName(port);
            info.description = getServiceDescription(port);
            info.risk = getRiskLevel(port);
            results.push_back(info);
        }
        
        return results;
    }
    
    vector<PortInfo> quickScan(const string& host) {
        // Scan most common ports
        vector<int> commonPorts = {
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 
            993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017
        };
        
        cout << CYAN << "\n[*] Quick scanning " << commonPorts.size() 
             << " common ports on " << host << RESET << endl << endl;
        
        openPorts.clear();
        scannedCount = 0;
        totalPorts = commonPorts.size();
        
        vector<thread> workers;
        
        auto startTime = chrono::steady_clock::now();
        
        for(int port : commonPorts) {
            workers.push_back(thread([this, host, port]() {
                scanPortWorker(host, port);
            }));
            
            // Limit concurrent threads
            if(workers.size() >= 20) {
                for(auto& w : workers) w.join();
                workers.clear();
            }
        }
        
        for(auto& w : workers) w.join();
        
        auto endTime = chrono::steady_clock::now();
        auto duration = chrono::duration_cast<chrono::seconds>(endTime - startTime);
        
        cout << "\n\n" << GREEN << "[+] Quick scan completed in " << duration.count() 
             << " seconds" << RESET << endl;
        cout << GREEN << "[+] Found " << openPorts.size() << " open ports" << RESET << endl << endl;
        
        sort(openPorts.begin(), openPorts.end());
        
        vector<PortInfo> results;
        for(int port : openPorts) {
            PortInfo info;
            info.port = port;
            info.service = getServiceName(port);
            info.description = getServiceDescription(port);
            info.risk = getRiskLevel(port);
            results.push_back(info);
        }
        
        return results;
    }
};

// ============= SERVICE DETECTOR =============

class ServiceDetector {
public:
    static string grabBanner(const string& host, int port, int timeout_ms = 2000) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if(sock < 0) return "";
        
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        
        struct sockaddr_in server;
        server.sin_family = AF_INET;
        server.sin_port = htons(port);
        
        struct hostent* he = gethostbyname(host.c_str());
        if(!he) {
            close(sock);
            return "";
        }
        
        memcpy(&server.sin_addr, he->h_addr_list[0], he->h_length);
        
        if(connect(sock, (struct sockaddr*)&server, sizeof(server)) < 0) {
            close(sock);
            return "";
        }
        
        // Try to receive banner
        char buffer[4096] = {0};
        recv(sock, buffer, sizeof(buffer) - 1, 0);
        
        close(sock);
        
        string banner(buffer);
        // Clean up banner
        banner.erase(remove(banner.begin(), banner.end(), '\n'), banner.end());
        banner.erase(remove(banner.begin(), banner.end(), '\r'), banner.end());
        
        return banner.substr(0, 100); // Limit length
    }
    
    static void analyzeService(const string& host, int port) {
        cout << YELLOW << "\n[*] Analyzing service on port " << port << RESET << endl;
        
        string banner = grabBanner(host, port);
        
        if(!banner.empty()) {
            cout << "  Banner: " << banner << endl;
            
            // Detect vulnerabilities based on banner
            if(banner.find("OpenSSH") != string::npos) {
                cout << GREEN << "  [+] SSH service detected" << RESET << endl;
                cout << YELLOW << "  [!] Check for weak passwords and key-based auth" << RESET << endl;
            }
            else if(banner.find("FTP") != string::npos) {
                cout << RED << "  [!] FTP service - Often vulnerable to attacks" << RESET << endl;
                cout << RED << "  [!] Consider using SFTP instead" << RESET << endl;
            }
            else if(banner.find("MySQL") != string::npos) {
                cout << YELLOW << "  [!] MySQL exposed - Verify authentication" << RESET << endl;
            }
        } else {
            cout << "  No banner retrieved" << endl;
        }
    }
};

// ============= VULNERABILITY CHECKER =============

class VulnerabilityChecker {
public:
    static void analyzePort(int port, const string& service) {
        cout << "\n" << BOLD << "Port " << port << " - " << service << RESET << endl;
        
        // Check for common vulnerabilities
        if(port == 21) {
            cout << RED << "  [!] FTP (Port 21)" << RESET << endl;
            cout << "      - Anonymous login may be enabled" << endl;
            cout << "      - Credentials sent in plaintext" << endl;
            cout << "      - Vulnerable to brute force attacks" << endl;
            cout << GREEN << "  [+] Recommendation: Use SFTP (port 22) instead" << RESET << endl;
        }
        else if(port == 22) {
            cout << YELLOW << "  [!] SSH (Port 22)" << RESET << endl;
            cout << "      - Check for weak passwords" << endl;
            cout << "      - Verify key-based authentication" << endl;
            cout << "      - Disable root login" << endl;
            cout << "      - Use fail2ban for brute force protection" << endl;
        }
        else if(port == 23) {
            cout << RED << "  [!!!] TELNET (Port 23) - CRITICAL RISK" << RESET << endl;
            cout << "      - All data sent in PLAINTEXT" << endl;
            cout << "      - Easy to intercept passwords" << endl;
            cout << "      - No encryption whatsoever" << endl;
            cout << RED << "  [+] ACTION REQUIRED: Disable Telnet immediately!" << RESET << endl;
        }
        else if(port == 80) {
            cout << YELLOW << "  [!] HTTP (Port 80)" << RESET << endl;
            cout << "      - Unencrypted web traffic" << endl;
            cout << "      - Vulnerable to man-in-the-middle attacks" << endl;
            cout << "      - No password protection in transit" << endl;
            cout << GREEN << "  [+] Recommendation: Upgrade to HTTPS (port 443)" << RESET << endl;
        }
        else if(port == 443) {
            cout << GREEN << "  [+] HTTPS (Port 443)" << RESET << endl;
            cout << "      - Encrypted traffic" << endl;
            cout << "      - Verify SSL/TLS configuration" << endl;
            cout << "      - Check certificate validity" << endl;
            cout << "      - Ensure strong cipher suites" << endl;
        }
        else if(port == 445) {
            cout << RED << "  [!!] SMB (Port 445) - HIGH RISK" << RESET << endl;
            cout << "      - Common target for ransomware (WannaCry, etc.)" << endl;
            cout << "      - Vulnerable to EternalBlue exploit" << endl;
            cout << "      - Used for lateral movement in networks" << endl;
            cout << RED << "  [+] ACTION: Update Windows, disable SMBv1" << RESET << endl;
        }
        else if(port == 3306) {
            cout << YELLOW << "  [!] MySQL (Port 3306)" << RESET << endl;
            cout << "      - Database should not be internet-facing" << endl;
            cout << "      - Check for default passwords" << endl;
            cout << "      - Verify firewall rules" << endl;
            cout << "      - Use strong authentication" << endl;
        }
        else if(port == 3389) {
            cout << RED << "  [!!] RDP (Port 3389) - HIGH RISK" << RESET << endl;
            cout << "      - Common brute force target" << endl;
            cout << "      - Vulnerable to BlueKeep (CVE-2019-0708)" << endl;
            cout << "      - Should use VPN or firewall restriction" << endl;
            cout << RED << "  [+] ACTION: Use NLA, complex passwords, 2FA" << RESET << endl;
        }
        else if(port == 5900) {
            cout << RED << "  [!!] VNC (Port 5900) - HIGH RISK" << RESET << endl;
            cout << "      - Often uses weak passwords" << endl;
            cout << "      - Many implementations have vulnerabilities" << endl;
            cout << "      - Easy to brute force" << endl;
            cout << RED << "  [+] ACTION: Use SSH tunnel or VPN" << RESET << endl;
        }
        else if(port == 8080 || port == 8443) {
            cout << YELLOW << "  [!] HTTP Alt (Port " << port << ")" << RESET << endl;
            cout << "      - Alternative web server port" << endl;
            cout << "      - May be development/admin interface" << endl;
            cout << "      - Check if should be public" << endl;
        }
    }
    
    static void generateReport(const vector<PortScanner::PortInfo>& results) {
        cout << "\n" << BOLD << CYAN << "═══════════════════════════════════════" << RESET << endl;
        cout << BOLD << "    SECURITY ASSESSMENT REPORT" << RESET << endl;
        cout << BOLD << CYAN << "═══════════════════════════════════════" << RESET << endl;
        
        int highRisk = 0, mediumRisk = 0, lowRisk = 0;
        
        for(const auto& port : results) {
            if(port.risk == "HIGH") highRisk++;
            else if(port.risk == "MEDIUM") mediumRisk++;
            else lowRisk++;
        }
        
        cout << "\n" << BOLD << "Risk Summary:" << RESET << endl;
        cout << RED << "  High Risk Ports: " << highRisk << RESET << endl;
        cout << YELLOW << "  Medium Risk Ports: " << mediumRisk << RESET << endl;
        cout << GREEN << "  Low Risk Ports: " << lowRisk << RESET << endl;
        
        if(highRisk > 0) {
            cout << "\n" << RED << BOLD << "[!!!] CRITICAL: High risk ports detected!" << RESET << endl;
            cout << RED << "Action required to secure your system." << RESET << endl;
        }
        
        cout << "\n" << BOLD << "Detailed Findings:" << RESET << endl;
        
        for(const auto& port : results) {
            string color = (port.risk == "HIGH") ? RED : 
                          (port.risk == "MEDIUM") ? YELLOW : GREEN;
            
            cout << "\n" << color << "Port " << port.port << " [" << port.risk << "]" << RESET << endl;
            cout << "  Service: " << port.service << endl;
            cout << "  Info: " << port.description << endl;
            
            analyzePort(port.port, port.service);
        }
        
        cout << "\n" << BOLD << CYAN << "═══════════════════════════════════════" << RESET << endl;
        cout << BOLD << "        END OF REPORT" << RESET << endl;
        cout << BOLD << CYAN << "═══════════════════════════════════════" << RESET << endl << endl;
    }
};

// ============= MAIN PROGRAM =============

void printBanner() {
    cout << BOLD << CYAN;
    cout << "\n╔═══════════════════════════════════════════════╗\n";
    cout << "║                                               ║\n";
    cout << "║         PhoneSec Scanner v1.0                ║\n";
    cout << "║    Professional Security Testing Tool        ║\n";
    cout << "║                                               ║\n";
    cout << "╚═══════════════════════════════════════════════╝\n";
    cout << RESET << endl;
    
    cout << RED << BOLD << "⚠  ETHICAL USE ONLY ⚠" << RESET << endl;
    cout << "Only scan systems YOU OWN or have written permission to test.\n";
    cout << "Unauthorized scanning is ILLEGAL.\n" << endl;
}

void printMenu() {
    cout << BOLD << "\n=== Main Menu ===" << RESET << endl;
    cout << "1. Quick Scan (Common ports)" << endl;
    cout << "2. Full Scan (All 65535 ports)" << endl;
    cout << "3. Custom Port Range" << endl;
    cout << "4. Single Port Analysis" << endl;
    cout << "5. Scan Localhost (127.0.0.1)" << endl;
    cout << "0. Exit" << endl;
    cout << "\nChoice: ";
}

int main() {
    printBanner();
    
    cout << "This tool helps you:" << endl;
    cout << "  ✓ Find open ports on YOUR devices" << endl;
    cout << "  ✓ Identify security vulnerabilities" << endl;
    cout << "  ✓ Get remediation recommendations" << endl;
    cout << "  ✓ Learn professional pentesting" << endl;
    
    PortScanner scanner;
    ServiceDetector detector;
    VulnerabilityChecker checker;
    
    int choice;
    do {
        printMenu();
        cin >> choice;
        cin.ignore();
        
        if(choice == 0) break;
        
        string target;
        if(choice != 5) {
            cout << "\nEnter target (IP or hostname): ";
            getline(cin, target);
            
            if(target.empty()) {
                cout << RED << "Invalid target!" << RESET << endl;
                continue;
            }
        } else {
            target = "127.0.0.1";
            cout << "\nTarget set to localhost (127.0.0.1)" << endl;
        }
        
        vector<PortScanner::PortInfo> results;
        
        switch(choice) {
            case 1: {
                // Quick scan
                results = scanner.quickScan(target);
                break;
            }
            case 2: {
                // Full scan
                cout << YELLOW << "\n[!] Warning: Full scan takes 10-30 minutes!" << RESET << endl;
                cout << "Continue? (y/n): ";
                char confirm;
                cin >> confirm;
                cin.ignore();
                
                if(confirm == 'y' || confirm == 'Y') {
                    results = scanner.scanRange(target, 1, 65535, 100);
                }
                break;
            }
            
            case 3: {
                // Custom range
                int start, end;
                cout << "Start port (1-65535): ";
                cin >> start;
                cout << "End port (1-65535): ";
                cin >> end;
                cin.ignore();
                
                if(start < 1 || start > 65535 || end < 1 || end > 65535 || start > end) {
                    cout << RED << "Invalid port range!" << RESET << endl;
                    break;
                }
                
                results = scanner.scanRange(target, start, end);
                break;
            }
            
            case 4: {
                // Single port
                int port;
                cout << "Port number (1-65535): ";
                cin >> port;
                cin.ignore();
                
                if(port < 1 || port > 65535) {
                    cout << RED << "Invalid port!" << RESET << endl;
                    break;
                }
                
                cout << "\n[*] Testing port " << port << " on " << target << "..." << endl;
                
                if(scanner.scanPort(target, port)) {
                    cout << GREEN << "[+] Port " << port << " is OPEN" << RESET << endl;
                    
                    PortScanner::PortInfo info;
                    info.port = port;
                    info.service = PortScanner::getServiceName(port);
                    info.description = PortScanner::getServiceDescription(port);
                    info.risk = PortScanner::getRiskLevel(port);
                    
                    detector.analyzeService(target, port);
                    checker.analyzePort(port, info.service);
                } else {
                    cout << RED << "[-] Port " << port << " is CLOSED" << RESET << endl;
                }
                continue;
            }
            case 5: {
                // Localhost scan
                results = scanner.quickScan(target);
                break;
            }
            
            default:
                cout << RED << "Invalid choice!" << RESET << endl;
                continue;
        }
        
        // Display results
        if(!results.empty()) {
            cout << "\n" << BOLD << GREEN << "Open Ports Found:" << RESET << endl;
            cout << "─────────────────────────────────────────" << endl;
            printf("%-10s %-15s %-10s\n", "PORT", "SERVICE", "RISK");
            cout << "─────────────────────────────────────────" << endl;
            
            for(const auto& port : results) {
                string color = (port.risk == "HIGH") ? RED : 
                              (port.risk == "MEDIUM") ? YELLOW : GREEN;
                              
                cout << color;
                printf("%-10d %-15s %-10s\n", 
                       port.port, port.service.c_str(), port.risk.c_str());
                cout << RESET;
            }
            
            // Generate full security report
            checker.generateReport(results);
            
            // Save to file
            cout << "\nSave report to file? (y/n): ";
            char save;
            cin >> save;
            cin.ignore();
            
            if(save == 'y' || save == 'Y') {
                time_t now = time(0);
                char filename[100];
                strftime(filename, sizeof(filename), "security_report_%Y%m%d_%H%M%S.txt", localtime(&now));
                
                ofstream report(filename);
                report << "PhoneSec Scanner - Security Report\n";
                report << "Target: " << target << "\n";
                report << "Scan Time: " << ctime(&now) << "\n\n";
                report << "Open Ports:\n";
                
                for(const auto& port : results) {
                    report << "Port " << port.port << " - " << port.service 
                           << " [" << port.risk << "]\n";
                    report << "  " << port.description << "\n\n";
                }
                
                report.close();
                cout << GREEN << "[+] Report saved to: " << filename << RESET << endl;
            }
        }
        
    } while(choice != 0);
    
    cout << "\n" << GREEN << "Thank you for using PhoneSec Scanner!" << RESET << endl;
    cout << "Stay ethical. Stay legal. Stay secure.\n" << endl;
    
    return 0;
}
