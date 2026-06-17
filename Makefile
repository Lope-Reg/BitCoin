CXX = g++
CXXFLAGS = -std=c++17 -O2 -Wall
TARGET = bitcoin_demo

all: $(TARGET)

$(TARGET): main.cpp sha256.h transaction.h merkle_tree.h block.h blockchain.h wallet.h
	$(CXX) $(CXXFLAGS) -o $(TARGET) main.cpp

clean:
	rm -f $(TARGET)

run: $(TARGET)
	./$(TARGET)

.PHONY: all clean run
