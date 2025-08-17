#include <pqxx/pqxx>
#include <openssl/rand.h>
#include <iostream>
#include <cstdlib>
#include <vector>
#include <chrono>
#include <string>
#include <cstring>

#include "aes_gcm.hpp"
#include "hex.hpp"

static std::vector<unsigned char> get_key() {
    const char* hex = std::getenv("ENC_KEY_HEX");
    if (hex && std::strlen(hex) == 64) {
        return from_hex(hex);
    }
    std::vector<unsigned char> key(32);
    RAND_bytes(key.data(), 32);
    std::cerr << "[WARN] ENC_KEY_HEX not set. Using ephemeral key (won't decrypt across runs).\n";
    std::cerr << "       Ephemeral key (hex): " << to_hex(key) << "\n";
    return key;
}

static std::string conn_str() {
    const char* c = std::getenv("PG_CONN");
    if (c && std::strlen(c) > 0) return std::string(c);
    return "host=localhost port=5432 dbname=encdb user=postgres password=postgres";
}

static void ensure_schema(pqxx::connection& conn) {
    pqxx::work txn(conn);
    txn.exec(R"(CREATE TABLE IF NOT EXISTS records(
        id SERIAL PRIMARY KEY,
        name TEXT UNIQUE,
        secret_data TEXT NOT NULL
    ))");
    txn.commit();
}

static void demo_insert_select(pqxx::connection& conn, const AesGcm& enc) {
    std::string name = "alpha";
    std::string secret = "very secret payload";
    std::string blob = enc.encrypt(secret);

    pqxx::work txn(conn);
    txn.exec_params("INSERT INTO records(name, secret_data) VALUES($1,$2) "
                    "ON CONFLICT(name) DO UPDATE SET secret_data=EXCLUDED.secret_data",
                    name, blob);
    txn.commit();

    pqxx::nontransaction ntxn(conn);
    auto r = ntxn.exec_params("SELECT id,name,secret_data FROM records WHERE name=$1", name);
    if (!r.empty()) {
        auto row = r[0];
        int id = row["id"].as<int>();
        std::string nm = row["name"].as<std::string>();
        std::string hex = row["secret_data"].as<std::string>();
        std::string plain = enc.decrypt(hex);
        std::cout << "id=" << id << " name=" << nm << " secret=" << plain << "\n";
        std::cout << "stored(secret_data hex)=" << hex << "\n";
    }
}

static void bench_inserts(pqxx::connection& conn, const AesGcm& enc, int N) {
    ensure_schema(conn);
    auto t0 = std::chrono::steady_clock::now();
    {
        pqxx::work txn(conn);
        for (int i=0;i<N;++i) {
            std::string name = "rec-" + std::to_string(i);
            std::string secret = "payload-" + std::to_string(i);
            std::string blob = enc.encrypt(secret);
            txn.exec_params("INSERT INTO records(name, secret_data) VALUES($1,$2) "
                            "ON CONFLICT(name) DO UPDATE SET secret_data=EXCLUDED.secret_data",
                            name, blob);
            if ((i+1)%1000==0) {
                txn.commit();
                txn = pqxx::work(conn);
            }
        }
        txn.commit();
    }
    auto t1 = std::chrono::steady_clock::now();
    double ms = std::chrono::duration<double, std::milli>(t1-t0).count();
    std::cout << "Inserted " << N << " encrypted rows in " << ms << " ms (" << (N/ms) << " rows/ms)\n";
}

int main(int argc, char** argv) {
    try {
        auto key = get_key();
        AesGcm enc(key);

        std::string cs = conn_str();
        pqxx::connection conn(cs);
        if (!conn.is_open()) {
            std::cerr << "Failed to connect to Postgres.\n";
            return 1;
        }
        std::cout << "Connected to " << conn.dbname() << "\n";
        ensure_schema(conn);

        if (argc >= 2 && std::string(argv[1]) == "--bench") {
            int N = (argc >= 3) ? std::stoi(argv[2]) : 5000;
            bench_inserts(conn, enc, N);
        } else {
            demo_insert_select(conn, enc);
        }

    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
