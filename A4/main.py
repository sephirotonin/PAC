import numpy as np
import matplotlib.pyplot as plt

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
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

traces = np.fromfile("Traces.dat", dtype=np.int8)
traces = traces.reshape(256, 150000)

plaintexts = np.fromfile("plaintexts.dat", dtype=np.uint8)
plaintexts = plaintexts.reshape(16,256).T

print("traces:", traces.shape, " plaintexts:", plaintexts.shape)


# distinguisher
SAMPLE = 53440

def find_threshold(values):
    values = sorted(values) # Werte sortieren

    largest_gap = 0
    threshold = 0

    for i in range(len(values) - 1):
        gap = values[i + 1] - values[i] # Nachbarn miteinander vergleichen (sortiert)

        if gap > largest_gap: # Wenn Abstand größer, als alle bisherigen:
            largest_gap = gap # speichern
            threshold = (values[i] + values[i + 1]) / 2 # messwerte mit der größten Lücke / 2

    return threshold

# auf traces:
col = [int(trace[SAMPLE]) for trace in traces] # power values aller Traces an sample-pos

threshold = find_threshold(col)
print("Threshold:", threshold)


def distinguisher(trace):
    return int(trace[SAMPLE] > threshold) # 1 = Wert > threshold, 0 = Wert <= threshold



# key-space reduction (nutzt known plaintext byte + Sbox, um MSB aus sbox output für jeden key guess vorherzusegen)
key_candidates = set(range(256))

with open("keysets.txt", "w") as f:

    for trace_idx in range(256):
        observed_bump = distinguisher(traces[trace_idx])
        # bump tritt genau dann auf, wenn keine zusätzl. Reduktion erforderlich war (MSB aus sbox output = 0)
        # mit der anderen Polarität werden alle key candidates ausgeschlossen (ist also in sich widersprüchlich)
        observed = 1 - observed_bump 

        plaintext_byte = plaintexts[trace_idx, 0]

        for key in key_candidates.copy():
            intermediate = sbox[plaintext_byte ^ key] # theoretischer sbox output für einen mögl. key Kandidaten
            predicted = (intermediate >> 7) & 1 # MSB des sbox output

            if predicted != observed: # Vorhersage für MSB passt nciht zur Beobachtung
                key_candidates.remove(key) # Key-Kandidat entfernen

        line = f"Trace {trace_idx}: {len(key_candidates)} candidates remaining: {sorted(key_candidates)}"

        print(line)
        f.write(line + "\n")

print("\nRecovered first key byte:")

for key in key_candidates:
    print(hex(key))


# plot
SAMPLE = 53440
window = slice(SAMPLE - 80, SAMPLE + 120)  # lokales Fenster um den punkt

labels = np.array([distinguisher(t) for t in traces]) # Klassifizierung; 1 = hoher Bump

fig, plots = plt.subplots(2, 1, figsize=(12, 8))

# oberer plot: power values am distinguisher sample beider Klassen
vals = traces[:, SAMPLE]

plots[0].hist(vals[labels == 1], bins=50, label="high bump (MSB=0, no reduction)", color="teal") # gruppe 1
plots[0].hist(vals[labels == 0], bins=50, label="low bump (MSB=1, reduction)", color="purple") # gruppe 2
plots[0].axvline(threshold, color="red", linestyle="--", label="Threshold")
plots[0].set_title("Power values at distinguisher sample")
plots[0].set_xlabel("Power value")
plots[0].set_ylabel("Count")
plots[0].legend()
plots[0].grid()

# unterer plot: Mittelwerte beider Klassen
mean_high = traces[labels == 1][:, window].mean(axis=0) 
mean_low = traces[labels == 0][:, window].mean(axis=0)

x = np.arange(window.start, window.stop)

plots[1].plot(x, mean_high, label="MSB=0 (no reduction)", color="cyan")
plots[1].plot(x, mean_low, label="MSB=1 (reduction)", color="purple")
plots[1].axvline(SAMPLE, color="red", linestyle="--", label="Distinguisher sample")
plots[1].set_title("Mean power traces of both classes")
plots[1].set_xlabel("Sample index")
plots[1].set_ylabel("Mean Power")
plots[1].legend()
plots[1].grid()

plt.tight_layout()
plt.savefig("plot.png")
plt.show()

print("High bump:", np.sum(labels == 1))
print("Low bump:", np.sum(labels == 0))