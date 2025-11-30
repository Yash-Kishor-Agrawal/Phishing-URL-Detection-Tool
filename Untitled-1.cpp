#include <iostream>
#include <regex>
#include <vector>
#include <string>
#include <algorithm>
using namespace std;

// Rule 1: Check if URL length is suspicious
bool isLongURL(const string &url) {
    return url.length() > 75;
}

// Rule 2: Check if URL contains '@'
bool containsAtSymbol(const string &url) {
    return url.find('@') != string::npos;
}

// Rule 3: Check if URL uses an IP address instead of domain
bool containsIPAddress(const string &url) {
    regex ip_pattern(R"(https?:\/\/\d{1,3}(\.\d{1,3}){3})");
    return regex_search(url, ip_pattern);
}

// Rule 4: Check if URL is not using HTTPS
bool notUsingHTTPS(const string &url) {
    return url.find("https://") != 0;
}

// Rule 5: Too many subdomains (more than 3 dots)
bool tooManySubdomains(const string &url) {
    return count(url.begin(), url.end(), '.') > 3;
}

// Rule 6: Suspicious keywords in URL
bool containsSuspiciousKeywords(const string &url) {
    vector<string> keywords = {"login", "verify", "update", "secure", "account", "bank"};
    string lowerUrl = url;
    transform(lowerUrl.begin(), lowerUrl.end(), lowerUrl.begin(), ::tolower);

    for (const string &word : keywords) {
        if (lowerUrl.find(word) != string::npos) {
            return true;
        }
    }
    return false;
}

// Evaluate URL and assign phishing score
int evaluateURL(const string &url, vector<string> &flags) {
    int score = 0;

    if (isLongURL(url)) { flags.push_back("URL too long"); score += 2; }
    if (containsAtSymbol(url)) { flags.push_back("Contains '@' symbol"); score += 2; }
    if (containsIPAddress(url)) { flags.push_back("Contains IP address"); score += 3; }
    if (notUsingHTTPS(url)) { flags.push_back("Not using HTTPS"); score += 2; }
    if (tooManySubdomains(url)) { flags.push_back("Too many subdomains"); score += 2; }
    if (containsSuspiciousKeywords(url)) { flags.push_back("Contains suspicious keyword"); score += 3; }

    return score;
}

int main() {
    cout << "Enter URLs (one per line). Press ENTER on an empty line to finish input.\n";

    vector<string> userURLs;
    string line;
    while (true) {
        cout << "> ";
        if (!std::getline(cin, line)) break; // EOF
        // trim whitespace from both ends (simple)
        size_t start = line.find_first_not_of(" \t\r\n");
        if (start == string::npos) break; // empty or whitespace-only line -> finish
        size_t end = line.find_last_not_of(" \t\r\n");
        string url = line.substr(start, end - start + 1);

        if (url.empty()) break;
        userURLs.push_back(url);
    }

    if (userURLs.empty()) {
        cout << "No URLs provided. Exiting.\n";
        return 0;
    }

    for (const string &url : userURLs) {
        vector<string> flags;
        int score = evaluateURL(url, flags);

        cout << "URL: " << url << endl;
        if (flags.empty()) {
            cout << "✅ Looks Safe!" << endl;
        } else {
            cout << "⚠️ Flags: ";
            for (const string &f : flags) {
                cout << f << "; ";
            }
            cout << endl;
            if (score >= 5)
                cout << "🚨 Likely Phishing! (Score: " << score << ")\n";
            else
                cout << "⚠️ Suspicious but not confirmed (Score: " << score << ")\n";
        }
        cout << "-----------------------------" << endl;
    }

    return 0;
}
