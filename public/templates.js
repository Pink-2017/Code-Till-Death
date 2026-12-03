window.CppTemplates = (() => {
  function makeRng(seed) {
    let s = (seed || 12345) >>> 0;
    return () => {
      s = (Math.imul(1664525, s) + 1013904223) >>> 0;
      return s / 4294967296;
    };
  }

  function splitCipher(str, size = 30) {
    const matches = str.match(new RegExp('.{1,' + size + '}', 'g'));
    return matches ? matches.join('" \n"') : str;
  }

  function renderImageHex(msg) {
    const rand = makeRng((msg.seq || 1) * 7919 + 17);
    const bytes = [];
    for (let i = 0; i < 24; i++) {
      bytes.push('0x' + Math.floor(rand() * 256).toString(16).padStart(2, '0'));
    }
    return `#include<iostream>
#include<cstdint>
using namespace std;

// Binary frame buffer (${(msg.media_id || '').slice(0, 8)})
static const uint8_t frame_buf[] = {
    ${bytes.slice(0, 8).join(', ')},
    ${bytes.slice(8, 16).join(', ')},
    ${bytes.slice(16, 24).join(', ')}
};

int main() {
    cout << "Buffer len: " << sizeof(frame_buf) << " bytes" << endl;
    return 0;
}`;
  }

  function render(msg) {
    if (msg.msg_type === 'image') {
      return renderImageHex(msg);
    }
    const rand = makeRng((msg.seq || 1) * 9973 + 42);
    const rInt = (min, max) => Math.floor(rand() * (max - min)) + min;
    const rHex = (len) =>
      Math.floor(rand() * Math.pow(16, len))
        .toString(16)
        .padStart(len, '0');
    const payload = splitCipher((msg.ciphertext_b64 || '').slice(0, 180));
    const keySlice = (msg.iv_b64 || '').slice(0, 8);

    const templates = [
      // 0: HashComputer
      () => `#include<iostream>
#include<algorithm>
#include<vector>
#include<cmath>
#include<numeric>
using namespace std;

class HashComputer {
private:
    vector<int> data;
    vector<int> primes;

    void generatePrimes(int n) {
        primes.clear();
        vector<bool> isPrime(n + 1, true);
        for(int p = 2; p * p <= n; p++) {
            if(isPrime[p]) {
                for(int i = p * p; i <= n; i += p) isPrime[i] = false;
            }
        }
        for(int p = 2; p <= n; p++) {
            if(isPrime[p]) primes.push_back(p);
        }
    }

    int mixData(int a, int b) { return ((a << 5) - a) ^ b; }

public:
    HashComputer() { generatePrimes(${rInt(200, 700)}); }

    void computeHash() {
        data.resize(${rInt(10, 40)});
        for(size_t i = 0; i < data.size(); i++) {
            data[i] = (i * ${rInt(10, 100)}) ^ 0x${rHex(4)};
        }
        sort(data.begin(), data.end());
        string encoded = "${payload}";
        int result = 0;
        for(auto& val : data) result += val & 0xFF;
        for(size_t p = 0; p < min(primes.size(), static_cast<size_t>(${rInt(10, 30)})); p++) {
            result = mixData(result, primes[p]);
        }
        cout << "Hash: 0x" << hex << result << dec << endl;
    }
};

int main() {
    HashComputer hc;
    hc.computeHash();
    return 0;
}`,

      // 1: DataProcessor
      () => `#include<iostream>
#include<string>
#include<vector>
#include<algorithm>
#include<cmath>
using namespace std;

class DataProcessor {
private:
    vector<int> buffer;
    vector<double> coefficients;
    string encKey = "${keySlice}";
    int processingStage = 0;

    void initializeBuffers() {
        buffer.reserve(${rInt(50, 150)});
        for(int i = 0; i < ${rInt(30, 110)}; i++) {
            buffer.push_back(i * 0x${rHex(2)});
        }
        coefficients.resize(${rInt(20, 60)});
        for(size_t j = 0; j < coefficients.size(); j++) {
            coefficients[j] = sin(j * 0.${rInt(1000, 9999)});
        }
    }

public:
    DataProcessor() { initializeBuffers(); processingStage = 1; }

    void processData() {
        int hash = 0x${rHex(8)};
        string payload = "${payload}";
        cout << "Processing: " << payload.length() << " bytes" << endl;
        sort(buffer.begin(), buffer.end());
        processingStage = 2;
    }
};

int main() {
    DataProcessor dp;
    dp.processData();
    return 0;
}`,

      // 2: NetworkManager
      () => `#include<iostream>
#include<vector>
#include<iomanip>
using namespace std;

struct Packet {
    int seq_num;
    string data;
    long timestamp;
    int priority;
};

class NetworkManager {
private:
    vector<Packet> packetQueue;

public:
    void transmitPacket() {
        Packet p;
        p.seq_num = ${rInt(1000, 9999)};
        p.timestamp = ${msg.created_at || Date.now()};
        p.priority = ${rInt(1, 9)};
        p.data = "${payload}";
        cout << "TX[" << p.seq_num << "]: " << p.data.substr(0, 8) << "..." << endl;
        packetQueue.push_back(p);
    }
};

int main() {
    NetworkManager nm;
    nm.transmitPacket();
    return 0;
}`,

      // 3: FileHandler
      () => `#include<iostream>
#include<fstream>
#include<vector>
using namespace std;

class FileHandler {
private:
    long fileSize = 0;

    int computeCRC(const unsigned char* buf, size_t len) {
        int crc = 0xFFFF;
        for(size_t i = 0; i < len; i++) crc ^= (buf[i] << 1);
        return crc & 0xFFFF;
    }

public:
    void writeData() {
        unsigned char buffer[${rInt(16, 64)}];
        for(size_t i = 0; i < sizeof(buffer); i++) buffer[i] = (i * 13) & 0xFF;
        string payload = "${payload}";
        fileSize += sizeof(buffer) + payload.length();
        cout << "CRC: 0x" << hex << computeCRC(buffer, sizeof(buffer)) << dec << endl;
        cout << "Written " << fileSize << " bytes total" << endl;
    }
};

int main() {
    FileHandler fh;
    fh.writeData();
    return 0;
}`,

      // 4: ThreadPool
      () => `#include<iostream>
#include<thread>
#include<mutex>
#include<vector>
#include<queue>
using namespace std;

mutex mtx;
queue<int> taskQueue;

class ThreadPool {
private:
    vector<thread> workers;
    int numThreads;

public:
    ThreadPool(int n) : numThreads(n) {
        for(int i = 0; i < ${rInt(20, 60)}; i++) taskQueue.push(i * 0x${rHex(2)});
    }

    static void workerThread(int id) {
        mtx.lock();
        string data = "${payload}";
        cout << "Thread[" << id << "] processed: " << data.length() << " bytes" << endl;
        mtx.unlock();
    }

    void run() {
        for(int i = 0; i < numThreads; i++) workers.emplace_back(workerThread, i);
        for(auto& t : workers) if(t.joinable()) t.join();
    }
};

int main() {
    ThreadPool pool(${rInt(2, 6)});
    pool.run();
    return 0;
}`,
    ];

    const idx = Math.abs(Number(msg.template_idx || 0)) % templates.length;
    return templates[idx]();
  }

  return { render };
})();
