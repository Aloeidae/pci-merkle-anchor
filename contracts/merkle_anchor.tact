import "@stdlib/deploy";
import "@stdlib/ownable";

struct BatchAnchor {
    batchId: Int as uint64;
    merkleRoot: Int as uint256;
    recordCount: Int as uint32;
    totalMinorUnits: Int as uint64;
    anchoredAt: Int as uint32;
}

message AnchorBatch {
    batchId: Int as uint64;
    merkleRoot: Int as uint256;
    recordCount: Int as uint32;
    totalMinorUnits: Int as uint64;
}

message AnchorRecorded {
    batchId: Int as uint64;
    merkleRoot: Int as uint256;
    recordCount: Int as uint32;
}

contract MerkleAnchor with Deployable, Ownable {
    owner: Address;
    latestBatchId: Int as uint64;
    batchCount: Int as uint32;
    anchors: map<Int, BatchAnchor>;

    init(owner: Address) {
        self.owner = owner;
        self.latestBatchId = 0;
        self.batchCount = 0;
    }

    receive(msg: AnchorBatch) {
        self.requireOwner();
        require(self.anchors.get(msg.batchId) == null, "Batch already anchored");
        require(msg.recordCount > 0, "Empty batch");

        let entry: BatchAnchor = BatchAnchor{
            batchId: msg.batchId,
            merkleRoot: msg.merkleRoot,
            recordCount: msg.recordCount,
            totalMinorUnits: msg.totalMinorUnits,
            anchoredAt: now()
        };

        self.anchors.set(msg.batchId, entry);
        self.batchCount = self.batchCount + 1;
        if (msg.batchId > self.latestBatchId) {
            self.latestBatchId = msg.batchId;
        }

        emit(AnchorRecorded{
            batchId: msg.batchId,
            merkleRoot: msg.merkleRoot,
            recordCount: msg.recordCount
        }.toCell());
    }

    get fun anchor(batchId: Int): BatchAnchor? {
        return self.anchors.get(batchId);
    }

    get fun latestBatch(): Int {
        return self.latestBatchId;
    }

    get fun totalBatches(): Int {
        return self.batchCount;
    }

    get fun verifyRoot(batchId: Int, expectedRoot: Int): Bool {
        let entry: BatchAnchor? = self.anchors.get(batchId);
        if (entry == null) {
            return false;
        }
        return entry!!.merkleRoot == expectedRoot;
    }
}
