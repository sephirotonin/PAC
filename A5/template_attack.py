import os
import numpy as np
import matplotlib.pyplot as plt

PROFILING_DIR = "./Profiling Traces/"
ATTACK_DIR = "./Attack Traces/"

N_PROFILING_FILES = 50
N_ATTACK_FILES = 10
N_POINTS_PER_TRACE = 6000
AES_STATE_BYTES = 16 # pro block
N_HD_CLASSES = 9 # hamming distance
N_POI = 100

# entry per record: nop(4) + trace(6000) +key(16) + pt(16) + ct(16)
RECORD_DTYPE = np.dtype([
    ("nop", "<u4"),
    ("trace", "<i1", (N_POINTS_PER_TRACE,)),
    ("key", "u1", (16,)),
    ("pt", "u1", (16,)),
    ("ct", "u1", (16,)),
])

sbox = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]
sbox = np.array(sbox, dtype=np.uint8)

HW_TABLE = np.zeros(256, dtype=np.uint8) # HW_TABLE[value] = # of 1-bits in byte value
for value in range(256):
    HW_TABLE[value] = bin(value).count("1")

SHIFTROWS_IDX = np.array([0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11])
#SHIFTROWS_IDX[i] = x: register i wird überschrieben von SBOX output von byte x -> recovered key byte

# read files
def read_file(path):
    return np.memmap(path, dtype=RECORD_DTYPE, mode="r", offset=4)  # skip not-header


def load_profiling_data():
    pt_parts = []
    key_parts = []
    trace_parts = []

    for i in range(1, N_PROFILING_FILES + 1):
        data = read_file(os.path.join(PROFILING_DIR, "Traces_" + str(i) + ".dat"))
        pt_parts.append(data["pt"])
        key_parts.append(data["key"])
        trace_parts.append(data["trace"])

    pt = np.concatenate(pt_parts) # in RAM einlesen
    key = np.concatenate(key_parts)
    traces = np.concatenate(trace_parts)

    return pt, key, traces


# hamming distance zwischen plaintext byte and ShiftRows output
def compute_hd(pt, key, byte_idx):
    src_byte_idx = SHIFTROWS_IDX[byte_idx] # key/plaintext byte für diesen slot
    sbox_out = sbox[pt[:,src_byte_idx] ^ key[:,src_byte_idx]]  # AddRoundKey + SubBytes

    return HW_TABLE[pt[:, byte_idx] ^ sbox_out]  # hamming Distanz zum alten Registerwert


def build_templates(pt, key, traces): # template: POIs + 9 class means/covariances pro byte slot
    POIs_l = []
    weights_l = [] #linear weight vector pro HD Klasse
    biases_l = [] # scalar bias

    for i in range(AES_STATE_BYTES):
        hd = compute_hd(pt, key, i) #profiling trace mit HD von byte slot labelen

        means_full = np.zeros((N_HD_CLASSES, N_POINTS_PER_TRACE)) # 9 class-mean traces, full length; für POI Selektion
        for h in range(N_HD_CLASSES):
            means_full[h] = traces[hd == h].mean(axis=0)

        # behalte N_POI sample points, die am stärksten abweichen
        variance = means_full.var(axis=0) 
        poi = np.argpartition(variance, -N_POI)[-N_POI:] # idx der top N_POI points

        poi_traces = traces[:, poi].astype(np.float64) #jeden trace reduzieren auf poi

        # gepoolte Kovarianz (selbe matrix für alle HD classes); für LD-score
        class_means = np.zeros((N_HD_CLASSES, N_POI))
        scatter = np.zeros((N_POI, N_POI)) # summe der äußeren produkte
        for h in range(N_HD_CLASSES):
            group = poi_traces[hd == h] # alle traces dieser HD Klasse
            class_means[h] = group.mean(axis=0)
            diff = group - class_means[h] #centre traces
            scatter += diff.transpose().dot(diff) # Beitrag dieser Klasse hinzufügen

        #gepoolte Kovarianzschätzung (unbiased)
        pooled_cov = scatter / (poi_traces.shape[0] - N_HD_CLASSES)
        inv_cov = np.linalg.inv(pooled_cov)

        # linearer Diskriminanzwert pro Klasse: score_h(x) = weight_h . x + bias_h
        #terme, die bei gepoolter Kovarianz für alle Klassen gleich sind, weglassen
        weights = class_means.dot(inv_cov) 
        bias = -0.5 * np.sum(weights * class_means, axis=1)

        POIs_l.append(poi)
        weights_l.append(weights)
        biases_l.append(bias)
        print("built template for byte slot " + str(i) + "/" + str(AES_STATE_BYTES - 1))

    return POIs_l, weights_l, biases_l



# attack phase
def log_sum_exp(x):
    m = np.max(x) # erst max subtr., damit exp() nicht overflowen kann

    return m + np.log(np.sum(np.exp(x - m)))


def attack_byte(weights, bias, poi, pt_attack, traces_attack, byte_idx):
    poi_traces = traces_attack[:, poi].astype(np.float64)
    n_traces = poi_traces.shape[0]

    #linearer Diskriminanzwert pro trace und pro HD Klasse (classifier bereits trainiert, d.h. man braucht keine Matrixinversion o.ä.)
    log_p_class = poi_traces.dot(weights.transpose()) + bias 

    plaintext_byte_idx = SHIFTROWS_IDX[byte_idx] # eigentliches key byte
    guesses = np.arange(256, dtype=np.uint8) #256 possible

    sbox_out = sbox[pt_attack[:, plaintext_byte_idx, None] ^ guesses]
    hd_guess = HW_TABLE[pt_attack[:, byte_idx, None] ^ sbox_out]  # Vorhergesagte HD klasse pro guess

    #classifier log-probability für jede vorhergesagte HD Klasse
    log_p_guess = np.take_along_axis(log_p_class, hd_guess, axis=1) 

    log_posterior = np.full(256, -np.log(256)) # flat prior über die 256 key guesses
    history = np.zeros((n_traces, 256)) # log posterior nach jedem trace

    for i in range(n_traces):
        log_posterior += log_p_guess[i]
        log_posterior -= log_sum_exp(log_posterior) # accumulate log-likelihood & normalize posterior
        history[i] = log_posterior

    best_guess = int(np.argmax(log_posterior)) # wahrscheinlichstes key-byte
    return best_guess, log_posterior, history


# plot
def plot_over_kg(log_posterior, best_guess, byte_idx, out_path):
    plt.figure(figsize=(9, 4))
    plt.plot(np.arange(256), log_posterior, linewidth=0.8, color="deepskyblue") # 1 punkt pro key guess
    plt.axvline(best_guess, color="mediumvioletred", linestyle="--", label="recovered key byte " + format(best_guess, "02x")) # winner
    plt.xlabel("key guess")
    plt.ylabel("log P(k|traces)")
    plt.title("log posterior per key guess for byte slot " + str(byte_idx) + " (key byte " + str(SHIFTROWS_IDX[byte_idx]) + ")")
    plt.legend()
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(out_path, dpi=120)
    plt.close()


def plot_over_traces(history, best_guess, byte_idx, out_path):
    plt.figure(figsize=(9, 4))
    for guess in range(256):
        if guess != best_guess:
            plt.plot(history[:, guess], color="lightsteelblue", linewidth=0.5, alpha=0.4) # jeder falsche guess
    plt.plot(history[:, best_guess], color="darkorange", linewidth=1.2,
              label="key byte " + format(best_guess, "02x")) # winner
    plt.xlabel("# of traces")
    plt.ylabel("log P(k|traces)")
    plt.title("log posterior vs number of traces for byte slot " + str(byte_idx) + " (key byte " + str(SHIFTROWS_IDX[byte_idx]) + ")")
    plt.legend()
    plt.grid(True)
    plt.tight_layout()
    plt.savefig(out_path, dpi=120)
    plt.close()


def first_stable_rank1_index(history, best_guess):
    order = np.argsort(-history, axis=1) # best guess zuerst, pro Reihe
    rank = np.argmax(order == best_guess, axis=1) + 1 # 1-based rank von best_guess, pro Reihe

    for i in range(len(rank)):

        if rank[i] == 1 and np.all(rank[i:] == 1): # Platz 1 hier und für alle Zeiten
            return i + 1
        
    return None



# keys.txt
def write_keys_file(recovered_keys, out_path):
    file = open(out_path, "w")
    set_number = 0

    for key in recovered_keys:
        set_number += 1
        file.write("key " + str(set_number) + ":\n")
        file.write(" hex: " + key.tobytes().hex() + "\n")
        file.write(" bytes(dec): " + str(key.tolist()) + "\n\n")
    file.close()

def write_stable_file(out_path, stable_counts, n_traces_available):
    file = open(out_path, "w")
    i = 0
    for count in stable_counts:
        file.write("  byte slot " + str(i) + ": " + str(count) + " traces\n")
        i += 1
    file.close()

# main
print("loading profiling data...")
pt, key, traces = load_profiling_data()

print("building templates...")
POIs_l, weights_l, biases_l = build_templates(pt, key, traces)

print("attacking all attack sets...")
recovered_keys = []
stable_counts = []

# mkdir plots
kg_dir = os.path.join("plots", "plot_over_kg")
traces_dir = os.path.join("plots", "plot_over_traces")

os.makedirs(kg_dir, exist_ok=True)
os.makedirs(traces_dir, exist_ok=True)

for i in range(1, N_ATTACK_FILES + 1):
    data = read_file(os.path.join(ATTACK_DIR, "Traces_" + str(i) + ".dat"))
    att_pt = data["pt"]
    att_traces = data["trace"]
    recovered_key = np.zeros(16, dtype=np.uint8)

    for b in range(AES_STATE_BYTES):
        best_guess, log_posterior, history = attack_byte(weights_l[b], biases_l[b], POIs_l[b], att_pt, att_traces, b)
        recovered_key[SHIFTROWS_IDX[b]] = best_guess

        if i == 1:  # plots & stabilization count sind nur für erstes attack set
            plot_over_kg(log_posterior, best_guess, b, os.path.join(kg_dir, f"plot_over_kg_" + str(b) + ".png"))
            plot_over_traces(history, best_guess, b, os.path.join(traces_dir, f"plot_over_traces_" + str(b) + ".png"))

            stable_counts.append(first_stable_rank1_index(history, best_guess))

    recovered_keys.append(recovered_key)
    print("attack set " + str(i) + " key: " + recovered_key.tobytes().hex())

write_keys_file(recovered_keys, "keys.txt")
print("keys done")

write_stable_file(os.path.join("traces_until_stable_rank1.txt"), stable_counts, data["pt"].shape[0])

print("Done! <(^-^<)")
