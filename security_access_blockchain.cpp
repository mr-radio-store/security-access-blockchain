#include <opencv2/opencv.hpp>
#include <iostream>
#include <vector>
#include <ctime>
#include <sstream>
#include <iomanip>
#include <map>
#include <openssl/sha.h>

using namespace std;
using namespace cv;

/* ================= SHA256 ================= */

string sha256(const string &input) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char*)input.c_str(), input.size(), hash);

    stringstream ss;
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++)
        ss << hex << setw(2) << setfill('0') << (int)hash[i];
    return ss.str();
}

/* ================= USER ================= */

struct User {
    string name;
    string role;
    string privateKey;
    string publicKey;
};

/* ================= ACCESS LOG ================= */

struct AccessLog {
    string user;
    string status;
    int timeSlot;
    string signature;
};

/* ================= SIGNATURE ================= */

string signData(const string &data, const string &key) {
    return sha256(data + key);
}

bool verifySignature(const AccessLog &log,
                     const string &pubKey) {

    string data = log.user +
                  log.status +
                  to_string(log.timeSlot);

    return sha256(data + pubKey) == log.signature;
}

/* ================= BLOCK ================= */

class Block {
public:
    int index;
    time_t timestamp;
    AccessLog data;
    string previousHash;
    string hash;

    Block(int idx, AccessLog log, string prev) {
        index = idx;
        timestamp = time(nullptr);
        data = log;
        previousHash = prev;
        hash = calculateHash();
    }

    string calculateHash() const {
        stringstream ss;
        ss << index << timestamp
           << data.user
           << data.status
           << data.timeSlot
           << previousHash;
        return sha256(ss.str());
    }
};

/* ================= BLOCKCHAIN ================= */

class Blockchain {
public:
    vector<Block> chain;

    Blockchain() {
        AccessLog genesis = {"system","genesis",0,""};
        chain.push_back(Block(0, genesis, "0"));
    }

    void addBlock(AccessLog log) {
        chain.push_back(Block(chain.size(),
                              log,
                              chain.back().hash));
    }

    bool isValid() {
        for(size_t i=1;i<chain.size();i++) {
            if(chain[i].hash != chain[i].calculateHash())
                return false;
            if(chain[i].previousHash != chain[i-1].hash)
                return false;
        }
        return true;
    }
};

/* ================= ACCESS CONTROL ================= */

// Office hours 8 to 18
bool timeAllowed(int hour) {
    return (hour >= 8 && hour <= 18);
}

bool roleAllowed(const User &u) {
    return (u.role == "Admin" ||
            u.role == "Employee");
}

/* ================= VISUAL ================= */

void drawFrame(Mat &frame,
               string text,
               Scalar color,
               int hour) {

    frame = Mat::zeros(600,1000,CV_8UC3);

    rectangle(frame, Rect(600,200,300,300),
              Scalar(200,200,200), -1);

    putText(frame,"SMART BUILDING",
            Point(620,180),
            FONT_HERSHEY_SIMPLEX,
            0.9,Scalar(255,255,255),2);

    rectangle(frame, Rect(720,350,60,150),
              color, -1);

    putText(frame,text,
            Point(100,500),
            FONT_HERSHEY_SIMPLEX,
            0.9,color,3);

    putText(frame,"Time: " + to_string(hour) + ":00",
            Point(100,100),
            FONT_HERSHEY_SIMPLEX,
            1.0,Scalar(0,255,255),2);
}

/* ================= MAIN ================= */

int main() {

    Blockchain chain;

    vector<User> users = {
        {"Alice","Admin","adminkey","adminkey"},
        {"Charlie","Employee","employeekey","employeekey"},
        {"Bob","Visitor","visitorkey","visitorkey"}
    };

    VideoWriter video("advanced_building.mp4",
        VideoWriter::fourcc('m','p','4','v'),
        30, Size(1000,600));

    Mat frame;

    map<string,int> accessCounter;

    /* ===== SIMULATE TIME FROM 6 TO 22 ===== */

    for(int hour = 6; hour <= 22; hour++) {

        for(auto &u : users) {

            string status;

            bool roleOK = roleAllowed(u);
            bool timeOK = timeAllowed(hour);

            if(roleOK && timeOK)
                status = "Access Granted";
            else
                status = "Access Denied";

            AccessLog log = {
                u.name,
                status,
                hour,
                signData(u.name + status +
                         to_string(hour),
                         u.privateKey)
            };

            if(verifySignature(log, u.publicKey)) {
                chain.addBlock(log);
                accessCounter[u.name]++;
            }

            Scalar color =
                (status == "Access Granted") ?
                Scalar(0,255,0) :
                Scalar(0,0,255);

            drawFrame(frame,
                      u.name + " -> " + status,
                      color,
                      hour);

            for(int i=0;i<30;i++)
                video.write(frame);
        }
    }

    video.release();

    imwrite("advanced_result.jpg", frame);

    cout<<"Blockchain valid: "
        << chain.isValid() << endl;

    cout<<"Total blocks: "
        << chain.chain.size() << endl;

    cout<<"\nAccess Statistics:\n";
    for(auto &p : accessCounter)
        cout<<p.first<<" attempts: "
            <<p.second<<endl;
}