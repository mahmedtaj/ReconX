#include <iostream>
#include "ui/Terminal.hpp"
#include "cli/ArgumentParser.hpp"
#include "core/Engine.hpp"
#include "report/Reporter.hpp"
#include "modules/PortScanner.hpp"
#include "modules/ServiceDetector.hpp"
#include "modules/DnsRecon.hpp"
#include "modules/HttpAnalyzer.hpp"
#include "modules/TlsInspector.hpp"
#include "modules/SubdomainEnum.hpp"
#include "modules/GeoIP.hpp"
#include "modules/CveMatcher.hpp"
#include <CLI/CLI.hpp>

using namespace reconx;

bool confirmAuthorization(const std::string& target) {
    std::cout << Color::YELLOW << "[!] Authorization Check: " << Color::RESET;
    std::cout << "Do you have permission to scan '" << target << "'? (y/n): ";
    char choice;
    std::cin >> choice;
    return (choice == 'y' || choice == 'Y');
}

int main(int argc, char** argv) {
    try {
        CliOptions opts = ArgumentParser::parse(argc, argv);
        Terminal::printBanner();

        if (opts.command.empty()) {
            Terminal::warning("No command provided. Use --help for usage.");
            return 1;
        }

        // Load CVE Database (Absolute path)
        std::string cveDbPath = "/home/kali/ReconX/cve_db.json";
        if (!CveMatcher::loadDatabase(cveDbPath)) {
            Terminal::warning("CVE database not found at: " + cveDbPath);
        }

        // Authorization Check
        if (opts.target != "127.0.0.1" && opts.target != "localhost") {
            if (!confirmAuthorization(opts.target)) {
                Terminal::error("Scan cancelled by user.");
                return 1;
            }
            Terminal::success("Authorization confirmed.\n");
        }

        // ==========================================
        // 1. SCAN
        // ==========================================
        if (opts.command == "scan") {
            Terminal::info("Starting TCP Scan on " + opts.target);
            std::vector<uint16_t> ports = opts.portsStr.empty() 
                ? PortScanner::getTop100Ports() 
                : PortScanner::parsePorts(opts.portsStr);

            ScanConfig cfg{opts.target, ports, opts.threads, opts.timeoutMs};
            auto results = PortScanner::scan(cfg);

            std::cout << "\n" << Color::CYAN << "  [ Port Scan Results ]" << Color::RESET << "\n";
            int openCount = 0;
            
            for (const auto& res : results) {
                std::string stateColor = (res.state == PortState::Open) ? Color::GREEN : 
                                         (res.state == PortState::Closed) ? Color::GREY : Color::YELLOW;
                std::cout << "    " << Color::CYAN << res.port << "\t" << stateColor 
                          << portStateToString(res.state) << Color::RESET;
                
                if (res.state == PortState::Open) {
                    openCount++;
                    
                    std::string ip = PortScanner::resolveIp(opts.target);
                    std::string service = ServiceDetector::getServiceName(res.port);
                    std::string banner = ServiceDetector::grabBanner(ip, res.port, opts.timeoutMs);
                    
                    std::cout << " (" << service << ")";
                    if (!banner.empty()) {
                        std::cout << " - " << banner.substr(0, 50);
                        auto cves = CveMatcher::match(service, banner);
                        if (!cves.empty()) {
                            std::cout << "\n";
                            for (const auto& cve : cves) {
                                std::cout << "        " << Color::RED << "[" << cve.severity << "] " 
                                          << cve.cveId << Color::RESET << " - " << cve.description << "\n";
                                
                                if (!cve.msfModule.empty()) {
                                    std::cout << "        " << Color::YELLOW << "└── MSF Module: " 
                                              << cve.msfModule << Color::RESET << "\n";
                                    std::cout << "        " << Color::GREY << "    Verify: msfconsole -q -x \"use " 
                                              << cve.msfModule << "; set RHOSTS " << opts.target 
                                              << "; check; exit\"" << Color::RESET << "\n";
                                }
                            }
                        }
                    }
                }
                std::cout << "\n";
            }
            
            if (openCount == 0) {
                Terminal::warning("No open ports found. Target might be firewalled or rate-limiting. Try specifying ports (-p) or lowering threads (-T).");
            } else {
                Terminal::success("Scan complete. Found " + std::to_string(openCount) + " open port(s).");
            }
        }

        // ==========================================
        // 2. DNS
        // ==========================================
        else if (opts.command == "dns") {
            Terminal::info("Starting DNS Reconnaissance on " + opts.target);
            auto result = DnsRecon::query(opts.target);
            if (!result.error.empty()) {
                Terminal::error(result.error);
            } else {
                for (const auto& rec : result.records) {
                    std::cout << "  " << Color::CYAN << rec.type << "\t" << Color::RESET << rec.value << "\n";
                }
            }
        }

        // ==========================================
        // 3. HTTP
        // ==========================================
        else if (opts.command == "http") {
            Terminal::info("Starting HTTP Analysis on " + opts.target);
            auto result = HttpAnalyzer::analyze(opts.target, opts.timeoutMs);
            if (!result.error.empty()) {
                Terminal::error(result.error);
            } else {
                std::cout << "  Status: " << result.statusCode << " " << result.statusText << "\n";
                std::cout << "  Server: " << result.serverHeader << "\n";
            }
        }

        // ==========================================
        // 4. TLS
        // ==========================================
        else if (opts.command == "tls") {
            Terminal::info("Starting TLS Inspection on " + opts.target);
            uint16_t port = opts.portsStr.empty() ? 443 : std::stoi(opts.portsStr);
            auto result = TlsInspector::inspect(opts.target, port, opts.timeoutMs);
            if (!result.error.empty()) Terminal::error(result.error);
            if (!result.subject.empty()) {
                Terminal::success("TLS Details:");
                std::cout << "  Subject:      " << result.subject << "\n";
                std::cout << "  Issuer:       " << result.issuer << "\n";
                std::cout << "  Valid Until:  " << result.validUntil << "\n";
                std::cout << "  TLS Version:  " << result.tlsVersion << "\n";
                std::cout << "  Cert Valid:   " << (result.certValid ? "Yes" : "No") << "\n";
            }
        }

        // ==========================================
        // 5. FULL
        // ==========================================
        else if (opts.command == "full") {
            Terminal::info("Starting FULL Reconnaissance on " + opts.target);
            ScanSummary summary = Engine::run(opts);
            
            std::cout << "\n" << Color::CYAN << "  [ FULL SCAN SUMMARY ]" << Color::RESET << "\n";
            std::cout << "    Target:   " << summary.target << " (" << summary.resolvedIp << ")\n";
            std::cout << "    Duration: " << summary.durationSeconds << "s\n";

            // 1. PORTS
            if (!summary.ports.empty()) {
                std::cout << "\n" << Color::CYAN << "  [ Ports ]" << Color::RESET << "\n";
                bool hasOpen = false;
                for (const auto& p : summary.ports) {
                    std::string col = (p.state == PortState::Open) ? Color::GREEN : Color::GREY;
                    std::cout << "    " << Color::CYAN << p.port << "\t" << col 
                              << portStateToString(p.state) << Color::RESET;
                    if (!p.serviceName.empty()) std::cout << " (" << p.serviceName << ")";
                    std::cout << "\n";
                    if (p.state == PortState::Open) hasOpen = true;
                }
                if (!hasOpen) {
                    Terminal::warning("No open ports found. Target might be firewalled or rate-limiting.");
                }
            }

            // 2. DNS
            if (!summary.dns.empty() && !summary.dns[0].records.empty()) {
                std::cout << "\n" << Color::CYAN << "  [ DNS ]" << Color::RESET << "\n";
                for (const auto& rec : summary.dns[0].records) {
                    std::cout << "    " << Color::CYAN << rec.type << "\t" << Color::RESET << rec.value << "\n";
                }
            }
         // 3. HTTP
            if (!summary.http.empty()) {
                std::cout << "\n" << Color::CYAN << "  [ HTTP ]" << Color::RESET << "\n";
                for (const auto& h : summary.http) {
                    std::cout << "    " << h.url << "\n";
                    std::cout << "      Status: " << h.statusCode << " " << h.statusText << "\n";
                    std::cout << "      Server: " << h.serverHeader << "\n";
                }
            }

            // 4. TLS
            if (!summary.tls.empty()) {
                std::cout << "\n" << Color::CYAN << "  [ TLS ]" << Color::RESET << "\n";
                std::cout << "    Subject: " << summary.tls[0].subject << "\n";
                std::cout << "    Issuer:  " << summary.tls[0].issuer << "\n";
                std::cout << "    Valid:   " << (summary.tls[0].certValid ? "Yes" : "No") << "\n";
            }

            // 5. VULNERABILITIES (CVE)
            bool hasCve = false;
            for (const auto& w : summary.warnings) {
                if (w.find("[CVE]") != std::string::npos) { hasCve = true; break; }
            }
            if (hasCve) {
                std::cout << "\n" << Color::CYAN << "  [ Vulnerabilities ]" << Color::RESET << "\n";
                for (const auto& w : summary.warnings) {
                    if (w.find("[CVE]") != std::string::npos) {
                        // Parse: [CVE] ssh:22 | CVE-2015-5600 | HIGH | MaxAuthTries bypass | auxiliary/scanner/ssh/ssh_login
                        std::string cveStr = w.substr(6); // Remove "[CVE] "
                        
                        size_t pos1 = cveStr.find(" | ");
                        size_t pos2 = cveStr.find(" | ", pos1 + 3);
                        size_t pos3 = cveStr.find(" | ", pos2 + 3);
                        size_t pos4 = cveStr.find(" | ", pos3 + 3);

                        if (pos1 != std::string::npos && pos2 != std::string::npos && 
                            pos3 != std::string::npos && pos4 != std::string::npos) {
                            
                            std::string servicePort = cveStr.substr(0, pos1);
                            std::string cveId = cveStr.substr(pos1 + 3, pos2 - pos1 - 3);
                            std::string severity = cveStr.substr(pos2 + 3, pos3 - pos2 - 3);
                            std::string desc = cveStr.substr(pos3 + 3, pos4 - pos3 - 3);
                            std::string msfModule = cveStr.substr(pos4 + 3);

                            std::cout << "    " << Color::CYAN << "[" << servicePort << "] " 
                                      << Color::RED << cveId << " (" << severity << ")" << Color::RESET 
                                      << " - " << desc << "\n";
                                      
                            if (!msfModule.empty()) {
                                std::cout << "        " << Color::YELLOW << "└── MSF Module: " 
                                          << msfModule << Color::RESET << "\n";
                                std::cout << "        " << Color::GREY << "    Verify: msfconsole -q -x \"use " 
                                          << msfModule << "; set RHOSTS " << summary.target 
                                          << "; check; exit\"" << Color::RESET << "\n";
                            }
                        } else {
                            // Fallback
                            std::cout << "    " << Color::RED << cveStr << Color::RESET << "\n";
                        }
                    }
                }
            } else {
                std::cout << "\n" << Color::CYAN << "  [ Vulnerabilities ]" << Color::RESET << "\n";
                Terminal::metadata("No known CVEs matched.");
            }

            // 6. SUBDOMAINS
            bool isIp = (opts.target.find_first_not_of("0123456789.") == std::string::npos);
            if (!isIp) {
                Terminal::info("Enumerating subdomains...");
                auto subdomains = SubdomainEnum::enumerate(opts.target, "/home/kali/ReconX/wordlist.txt", opts.timeoutMs);
                if (!subdomains.empty()) {
                    std::cout << "\n" << Color::CYAN << "  [ Subdomains ]" << Color::RESET << "\n";
                    for (const auto& sub : subdomains) {
                        std::cout << "    " << Color::GREEN << "[+] " << Color::RESET << sub << "\n";
                    }
                }
            }

            // 7. GEOIP
            Terminal::info("Looking up GeoIP...");
            auto geo = GeoIP::lookup(summary.resolvedIp, opts.timeoutMs);
            if (geo.error.empty()) {
                std::cout << "\n" << Color::CYAN << "  [ GeoIP ]" << Color::RESET << "\n";
                std::cout << "    Country: " << geo.country << "\n";
                std::cout << "    City:    " << geo.city << "\n";
                std::cout << "    ISP:     " << geo.isp << "\n";
            }

            // Reports
            if (!opts.jsonOutput.empty()) {
                if (Reporter::saveJson(summary, opts.jsonOutput))
                    Terminal::success("JSON report saved to: " + opts.jsonOutput);
            }
            if (!opts.textOutput.empty()) {
                if (Reporter::saveText(summary, opts.textOutput))
                    Terminal::success("TXT report saved to: " + opts.textOutput);
            }

            Terminal::success("Full scan complete.");
        }

        // ==========================================
        // 6. SUBDOMAIN
        // ==========================================
        else if (opts.command == "subdomain") {
            Terminal::info("Starting Subdomain Enumeration on " + opts.target);
            std::string wordlist = opts.portsStr.empty() ? "/home/kali/ReconX/wordlist.txt" : opts.portsStr;
            Terminal::metadata("Using wordlist: " + wordlist);
            
            auto subdomains = SubdomainEnum::enumerate(opts.target, wordlist, opts.timeoutMs);
            
            if (subdomains.empty()) {
                Terminal::warning("No subdomains found.");
            } else {
                Terminal::success("Found " + std::to_string(subdomains.size()) + " subdomain(s):");
                for (const auto& sub : subdomains) {
                    std::cout << "  " << Color::GREEN << "[+] " << Color::RESET << sub << "\n";
                }
            }
        }

        // ==========================================
        // 7. GEOIP
        // ==========================================
        else if (opts.command == "geoip") {
            Terminal::info("Looking up GeoIP information for " + opts.target);
            
            std::string ip = PortScanner::resolveIp(opts.target);
            if (ip.empty()) {
                Terminal::error("Could not resolve target: " + opts.target);
                return 1;
            }
            
            Terminal::metadata("Resolved IP: " + ip);
            
            auto geo = GeoIP::lookup(ip, opts.timeoutMs);
            
            if (!geo.error.empty()) {
                Terminal::error(geo.error);
            } else {
                Terminal::success("GeoIP Information:");
                std::cout << "  " << Color::CYAN << "IP:      " << Color::RESET << geo.ip << "\n";
                std::cout << "  " << Color::CYAN << "Country: " << Color::RESET << geo.country << "\n";
                std::cout << "  " << Color::CYAN << "City:    " << Color::RESET << geo.city << "\n";
                std::cout << "  " << Color::CYAN << "ISP:     " << Color::RESET << geo.isp << "\n";
                std::cout << "  " << Color::CYAN << "Org:     " << Color::RESET << geo.org << "\n";
            }
        }

    } catch (const CLI::ParseError& e) {
        return 1;
    } catch (const std::exception& e) {
        Terminal::error(e.what());
        return 1;
    }

    std::cout << "\n";
    return 0;
}
