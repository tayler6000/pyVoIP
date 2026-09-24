from enum import Enum
from threading import Timer
from typing import Callable, Dict, Optional, Union
import audioop
import io
import pyVoIP
import random
import socket
import threading
import time
import warnings

__all__ = [
    "add_bytes",
    "byte_to_bits",
    "DynamicPayloadType",
    "DTMFEvent",
    "PayloadType",
    "RTPParseError",
    "RTPProtocol",
    "RTPPacketManager",
    "RTPClient",
    "TransmitType",
]


debug = pyVoIP.debug


def byte_to_bits(byte: bytes) -> str:
    nbyte = bin(ord(byte)).lstrip("-0b")
    nbyte = ("0" * (8 - len(nbyte))) + nbyte
    return nbyte


def add_bytes(byte_string: bytes) -> int:
    binary = ""
    for byte in byte_string:
        nbyte = bin(byte).lstrip("-0b")
        nbyte = ("0" * (8 - len(nbyte))) + nbyte
        binary += nbyte
    return int(binary, 2)


class DynamicPayloadType(Exception):
    pass


class RTPParseError(Exception):
    pass


class RTPProtocol(Enum):
    UDP = "udp"
    AVP = "RTP/AVP"
    SAVP = "RTP/SAVP"


class TransmitType(Enum):
    RECVONLY = "recvonly"
    SENDRECV = "sendrecv"
    SENDONLY = "sendonly"
    INACTIVE = "inactive"

    def __str__(self):
        return self.value


class PayloadType(Enum):
    def __new__(
        cls,
        value: Union[int, str],
        clock: int = 0,
        channel: int = 0,
        description: str = "",
    ):
        obj = object.__new__(cls)
        obj._value_ = value
        obj.rate = clock
        obj.channel = channel
        obj.description = description
        return obj

    @property
    def rate(self) -> int:
        return self._rate

    @rate.setter
    def rate(self, value: int) -> None:
        self._rate = value

    @property
    def channel(self) -> int:
        return self._channel

    @channel.setter
    def channel(self, value: int) -> None:
        self._channel = value

    @property
    def description(self) -> str:
        return self._description

    @description.setter
    def description(self, value: str) -> None:
        self._description = value

    def __int__(self) -> int:
        try:
            return int(self.value)
        except ValueError:
            pass
        raise DynamicPayloadType(
            self.description + " is a dynamically assigned payload"
        )

    def __str__(self) -> str:
        if isinstance(self.value, int):
            return self.description
        return str(self.value)

    # Audio
    PCMU = 0, 8000, 1, "PCMU"
    GSM = 3, 8000, 1, "GSM"
    G723 = 4, 8000, 1, "G723"
    DVI4_8000 = 5, 8000, 1, "DVI4"
    DVI4_16000 = 6, 16000, 1, "DVI4"
    LPC = 7, 8000, 1, "LPC"
    PCMA = 8, 8000, 1, "PCMA"
    G722 = 9, 8000, 1, "G722"
    L16_2 = 10, 44100, 2, "L16"
    L16 = 11, 44100, 1, "L16"
    QCELP = 12, 8000, 1, "QCELP"
    CN = 13, 8000, 1, "CN"
    # MPA channel varries, should be defined in the RTP packet.
    MPA = 14, 90000, 0, "MPA"
    G728 = 15, 8000, 1, "G728"
    DVI4_11025 = 16, 11025, 1, "DVI4"
    DVI4_22050 = 17, 22050, 1, "DVI4"
    G729 = 18, 8000, 1, "G729"

    # Video
    CELB = 25, 90000, 0, "CelB"
    JPEG = 26, 90000, 0, "JPEG"
    NV = 28, 90000, 0, "nv"
    H261 = 31, 90000, 0, "H261"
    MPV = 32, 90000, 0, "MPV"
    # MP2T is both audio and video per RFC 3551 July 2003 5.7
    MP2T = 33, 90000, 1, "MP2T"
    H263 = 34, 90000, 0, "H263"

    # Non-codec
    EVENT = "telephone-event", 8000, 0, "telephone-event"
    UNKNOWN = "UNKNOWN", 0, 0, "UNKNOWN CODEC"


class DTMFEvent:
    """Represents an RFC 2833 DTMF event for out-of-band DTMF transmission.

    RFC 2833 defines the format for carrying DTMF digits and other
    telephony events in RTP packets. Each DTMF event is sent as a
    4-byte payload within an RTP packet using the telephone-event
    payload type.

    Payload format (4 bytes):
        byte 0: event number (0-15 for DTMF digits)
        byte 1: bit 0 = end bit, bit 1 = reserved (0),
                bits 2-7 = volume (0-63, typically 10)
        bytes 2-3: duration in timestamp units (big-endian)

    The sender should:
        1. Send the first packet with the marker bit set.
        2. Send subsequent packets with the end bit cleared,
           updating the duration.
        3. After the key is released, send the final packet with
           the end bit set and the final duration.
        4. Repeat the final packet 2 more times for redundancy
           (per RFC 2833 section 3.6).
    """

    # Map DTMF characters to RFC 2833 event numbers
    DTMF_MAP = {
        "0": 0, "1": 1, "2": 2, "3": 3,
        "4": 4, "5": 5, "6": 6, "7": 7,
        "8": 8, "9": 9, "*": 10, "#": 11,
        "A": 12, "B": 13, "C": 14, "D": 15,
    }

    # Reverse map for decoding
    DTMF_REVERSE_MAP = {v: k for k, v in DTMF_MAP.items()}

    def __init__(self, digit: str, volume: int = 10):
        """Initialize a DTMF event.

        Args:
            digit: The DTMF digit character ('0'-'9', '*', '#', 'A'-'D').
            volume: The DTMF volume level (0-63, default 10).
                     0 means silence, higher values are louder.

        Raises:
            ValueError: If the digit is not a valid DTMF character
                        or volume is out of range.
        """
        digit = digit.upper()
        if digit not in self.DTMF_MAP:
            raise ValueError(
                f"Invalid DTMF digit: '{digit}'. "
                f"Must be one of: 0-9, *, #, A-D"
            )
        if not 0 <= volume <= 63:
            raise ValueError(
                f"Invalid DTMF volume: {volume}. Must be 0-63."
            )
        self.event = self.DTMF_MAP[digit]
        self.volume = volume
        self.digit = digit

    def to_bytes(self, end: bool, duration: int) -> bytes:
        """Serialize the DTMF event to a 4-byte RFC 2833 payload.

        Args:
            end: Whether the end bit should be set.
            duration: The event duration in timestamp units.

        Returns:
            4-byte payload for the RTP packet.
        """
        byte0 = self.event
        byte1 = (0x80 if end else 0x00) | (self.volume & 0x3F)
        byte2 = (duration >> 8) & 0xFF
        byte3 = duration & 0xFF
        return bytes([byte0, byte1, byte2, byte3])

    @classmethod
    def from_bytes(cls, data: bytes) -> "tuple[DTMFEvent, bool, int]":
        """Deserialize a 4-byte RFC 2833 payload.

        Args:
            data: 4-byte DTMF event payload.

        Returns:
            Tuple of (DTMFEvent, end_bit, duration).

        Raises:
            ValueError: If the event number is not a valid DTMF event.
        """
        if len(data) < 4:
            raise ValueError("DTMF event payload must be at least 4 bytes")
        event_num = data[0]
        end = bool(data[1] & 0x80)
        volume = data[1] & 0x3F
        duration = (data[2] << 8) | data[3]
        if event_num not in cls.DTMF_REVERSE_MAP:
            raise ValueError(
                f"Invalid DTMF event number: {event_num}"
            )
        digit = cls.DTMF_REVERSE_MAP[event_num]
        event = cls(digit, volume)
        return event, end, duration


class RTPPacketManager:
    def __init__(self):
        self.offset = 4294967296
        """
        The largest number storable in 4 bytes + 1. This will ensure the
        offset adjustment in self.write(offset, data) works.
        """
        self.buffer = io.BytesIO()
        self.bufferLock = threading.Lock()
        self.log = {}
        self.rebuilding = False
        self.need_padding = False

    def is_speaking(self) -> bool:
        return not self.need_padding

    def read(self, length: int = 160) -> bytes:
        # This acts functionally as a lock while the buffer is being rebuilt.
        while self.rebuilding:
            time.sleep(0.01)
        with self.bufferLock:
            packet = self.buffer.read(length)
            self.need_padding = (len(packet) < length)
            if self.need_padding:
                packet = packet + (b"\x80" * (length - len(packet)))
        return packet

    def rebuild(self, reset: bool, offset: int = 0, data: bytes = b"") -> None:
        self.rebuilding = True
        if reset:
            self.log = {}
            self.log[offset] = data
            self.buffer = io.BytesIO(data)
        else:
            bufferloc = self.buffer.tell()
            self.buffer = io.BytesIO()
            for pkt in self.log:
                self.write(pkt, self.log[pkt])
            self.buffer.seek(bufferloc, 0)
        self.rebuilding = False

    def write(self, offset: int, data: bytes) -> None:
        # TODO: Can this safely be changed to use context manager syntax?
        self.bufferLock.acquire()
        self.log[offset] = data
        bufferloc = self.buffer.tell()
        if offset < self.offset:
            """
            If the new timestamp is over 100,000 bytes before the
            earliest, erase the buffer.  This will stop memory errors.
            """
            reset = abs(offset - self.offset) >= 100000
            self.offset = offset
            self.bufferLock.release()
            """
            Rebuilds the buffer if something before the earliest
            timestamp comes in, this will stop overwritting.
            """
            self.rebuild(reset, offset, data)
            return
        offset = offset - self.offset
        self.buffer.seek(offset, 0)
        self.buffer.write(data)
        self.buffer.seek(bufferloc, 0)
        self.bufferLock.release()


class RTPMessage:
    def __init__(self, data: bytes, assoc: Dict[int, PayloadType]):
        self.RTPCompatibleVersions = pyVoIP.RTPCompatibleVersions
        self.assoc = assoc
        # Setting defaults to stop mypy from complaining
        self.version = 0
        self.padding = False
        self.extension = False
        self.CC = 0
        self.marker = False
        self.payload_type = PayloadType.UNKNOWN
        self.sequence = 0
        self.timestamp = 0
        self.SSRC = 0

        self.parse(data)

    def summary(self) -> str:
        data = ""
        data += f"Version: {self.version}\n"
        data += f"Padding: {self.padding}\n"
        data += f"Extension: {self.extension}\n"
        data += f"CC: {self.CC}\n"
        data += f"Marker: {self.marker}\n"
        data += (
            f"Payload Type: {self.payload_type} "
            + f"({self.payload_type.value})\n"
        )
        data += f"Sequence Number: {self.sequence}\n"
        data += f"Timestamp: {self.timestamp}\n"
        data += f"SSRC: {self.SSRC}\n"
        return data

    def parse(self, packet: bytes) -> None:
        byte = byte_to_bits(packet[0:1])
        self.version = int(byte[0:2], 2)
        if self.version not in self.RTPCompatibleVersions:
            raise RTPParseError(f"RTP Version {self.version} not compatible.")
        self.padding = bool(int(byte[2], 2))
        self.extension = bool(int(byte[3], 2))
        self.CC = int(byte[4:], 2)

        byte = byte_to_bits(packet[1:2])
        self.marker = bool(int(byte[0], 2))

        pt = int(byte[1:], 2)
        if pt in self.assoc:
            self.payload_type = self.assoc[pt]
        else:
            try:
                self.payload_type = PayloadType(pt)
                e = False
            except ValueError:
                e = True
            if e:
                raise RTPParseError(f"RTP Payload type {pt} not found.")

        self.sequence = add_bytes(packet[2:4])
        self.timestamp = add_bytes(packet[4:8])
        self.SSRC = add_bytes(packet[8:12])

        self.CSRC = []

        i = 12
        for x in range(self.CC):
            self.CSRC.append(packet[i : i + 4])
            i += 4

        if self.extension:
            pass

        self.payload = packet[i:]


class RTPClient:
    def __init__(
        self,
        assoc: Dict[int, PayloadType],
        inIP: str,
        inPort: int,
        outIP: str,
        outPort: int,
        sendrecv: TransmitType,
        dtmf: Optional[Callable[[str], None]] = None,
    ):
        self.NSD = True
        # Example: {0: PayloadType.PCMU, 101: PayloadType.EVENT}
        self.assoc = assoc
        debug("Selecting audio codec for transmission")
        for m in assoc:
            try:
                if int(assoc[m]) is not None:
                    debug(f"Selected {assoc[m]}")
                    """
                    Select the first available actual codec to encode with.
                    TODO: will need to change if video codecs
                    are ever implemented.
                    """
                    self.preference = assoc[m]
                    break
            except Exception:
                debug(f"{assoc[m]} cannot be selected as an audio codec")

        self.inIP = inIP
        self.inPort = inPort
        self.outIP = outIP
        self.outPort = outPort

        self.dtmf = dtmf

        self.pmout = RTPPacketManager()  # To Send
        self.pmin = RTPPacketManager()  # Received
        self.outOffset = random.randint(1, 5000)

        self.outSequence = random.randint(1, 100)
        self.outTimestamp = random.randint(1, 10000)
        self.outSSRC = random.randint(1000, 65530)

    def start(self) -> None:
        self.sin = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # Some systems just reply to the port they receive from instead of
        # listening to the SDP.
        self.sout = self.sin
        self.sin.bind((self.inIP, self.inPort))
        self.sin.setblocking(False)

        r = Timer(0, self.recv)
        r.name = "RTP Receiver"
        r.start()
        t = Timer(0, self.trans)
        t.name = "RTP Transmitter"
        t.start()

    def stop(self) -> None:
        self.NSD = False
        if hasattr(self, "sin"):
            self.sin.close()
        if hasattr(self, "sout"):
            self.sout.close()

    def is_speaking(self) -> bool:
        return self.pmout.is_speaking()

    def read(self, length: int = 160, blocking: bool = True) -> bytes:
        if not blocking:
            return self.pmin.read(length)
        packet = self.pmin.read(length)
        wait_count = 0
        while packet == (b"\x80" * length) and self.NSD and wait_count < 3:
            time.sleep(0.01)
            packet = self.pmin.read(length)
            wait_count += 1
        return packet

    def write(self, data: bytes) -> None:
        self.pmout.write(self.outOffset, data)
        self.outOffset += len(data)

    def recv(self) -> None:
        while self.NSD:
            try:
                packet = self.sin.recv(8192)
                self.parse_packet(packet)
            except BlockingIOError:
                time.sleep(0.01)
            except RTPParseError as e:
                debug(str(e))
            except OSError:
                pass

    def trans(self) -> None:
        while self.NSD:
            last_sent = time.monotonic_ns()
            payload = self.pmout.read()
            payload = self.encode_packet(payload)
            packet = b"\x80"  # RFC 1889 V2 No Padding Extension or CC.
            packet += chr(int(self.preference)).encode("utf8")
            try:
                packet += self.outSequence.to_bytes(2, byteorder="big")
            except OverflowError:
                self.outSequence = 0
            try:
                packet += self.outTimestamp.to_bytes(4, byteorder="big")
            except OverflowError:
                self.outTimestamp = 0
            packet += self.outSSRC.to_bytes(4, byteorder="big")
            packet += payload

            # debug(payload)

            try:
                self.sout.sendto(packet, (self.outIP, self.outPort))
            except OSError:
                warnings.warn(
                    "RTP Packet failed to send!",
                    RuntimeWarning,
                    stacklevel=2,
                )

            self.outSequence += 1
            self.outTimestamp += len(payload)
            # Calculate how long it took to generate this packet.
            # Then how long we should wait to send the next, then devide by 2.
            delay = (1 / self.preference.rate) * 160
            sleep_time = max(
                0, delay - ((time.monotonic_ns() - last_sent) / 1000000000)
            )
            time.sleep(sleep_time / self.trans_delay_reduction)

    @property
    def trans_delay_reduction(self) -> float:
        reduction = pyVoIP.TRANSMIT_DELAY_REDUCTION + 1
        return reduction if reduction else 1.0

    def parsePacket(self, packet: bytes) -> None:
        warnings.warn(
            "parsePacket is deprecated due to PEP8 compliance. "
            + "Use parse_packet instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.parse_packet(packet)

    def parse_packet(self, packet: bytes) -> None:
        msg = RTPMessage(packet, self.assoc)
        if msg.payload_type == PayloadType.PCMU:
            self.parse_pcmu(msg)
        elif msg.payload_type == PayloadType.PCMA:
            self.parse_pcma(msg)
        elif msg.payload_type == PayloadType.EVENT:
            self.parse_telephone_event(msg)
        else:
            raise RTPParseError(
                "Unsupported codec (parse): " + str(msg.payload_type)
            )

    def encodePacket(self, payload: bytes) -> bytes:
        warnings.warn(
            "encodePacket is deprecated due to PEP8 compliance. "
            + "Use encode_packet instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.encode_packet(payload)

    def encode_packet(self, payload: bytes) -> bytes:
        if self.preference == PayloadType.PCMU:
            return self.encode_pcmu(payload)
        elif self.preference == PayloadType.PCMA:
            return self.encode_pcma(payload)
        else:
            raise RTPParseError(
                "Unsupported codec (encode): " + str(self.preference)
            )

    def parsePCMU(self, packet: RTPMessage) -> None:
        warnings.warn(
            "parsePCMU is deprecated due to PEP8 compliance. "
            + "Use parse_pcmu instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.parse_pcmu(packet)

    def parse_pcmu(self, packet: RTPMessage) -> None:
        data = audioop.ulaw2lin(packet.payload, 1)
        data = audioop.bias(data, 1, 128)
        self.pmin.write(packet.timestamp, data)

    def encodePCMU(self, packet: bytes) -> bytes:
        warnings.warn(
            "encodePCMU is deprecated due to PEP8 compliance. "
            + "Use encode_pcmu instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.encode_pcmu(packet)

    def encode_pcmu(self, packet: bytes) -> bytes:
        packet = audioop.bias(packet, 1, -128)
        packet = audioop.lin2ulaw(packet, 1)
        return packet

    def parsePCMA(self, packet: RTPMessage) -> None:
        warnings.warn(
            "parsePCMA is deprecated due to PEP8 compliance. "
            + "Use parse_pcma instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.parse_pcma(packet)

    def parse_pcma(self, packet: RTPMessage) -> None:
        data = audioop.alaw2lin(packet.payload, 1)
        data = audioop.bias(data, 1, 128)
        self.pmin.write(packet.timestamp, data)

    def encodePCMA(self, packet: bytes) -> bytes:
        warnings.warn(
            "encodePCMA is deprecated due to PEP8 compliance. "
            + "Use encode_pcma instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.encode_pcma(packet)

    def encode_pcma(self, packet: bytes) -> bytes:
        packet = audioop.bias(packet, 1, -128)
        packet = audioop.lin2alaw(packet, 1)
        return packet

    def parseTelephoneEvent(self, packet: RTPMessage) -> None:
        warnings.warn(
            "parseTelephoneEvent "
            + "is deprecated due to PEP8 compliance. "
            + "Use parse_telephone_event instead.",
            DeprecationWarning,
            stacklevel=2,
        )
        return self.parse_telephone_event(packet)

    def parse_telephone_event(self, packet: RTPMessage) -> None:
        key = [
            "0",
            "1",
            "2",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            "9",
            "*",
            "#",
            "A",
            "B",
            "C",
            "D",
        ]

        payload = packet.payload
        event = key[payload[0]]
        """
        Commented out the following due to F841 (Unused variable).
        Might use at some point though, so I'm saving the logic.

        byte = byte_to_bits(payload[1:2])
        end = (byte[0] == '1')
        volume = int(byte[2:], 2)
        """

        if packet.marker:
            if self.dtmf is not None:
                self.dtmf(event)

    def send_dtmf(self, digit: str, duration: int = 160, volume: int = 10) -> None:
        """Send an RFC 2833 DTMF event via RTP.

        This method constructs and transmits DTMF packets according to
        RFC 2833. The transmission follows the recommended pattern:
        1. First packet with the RTP marker bit set (start of event).
        2. Intermediate packets with increasing duration (event in progress).
        3. Final packet with the end bit set.
        4. Two redundant retransmissions of the final packet for reliability.

        Args:
            digit: The DTMF digit to send ('0'-'9', '*', '#', 'A'-'D').
            duration: The total duration of the DTMF tone in timestamp
                      units. Default is 160 (20ms at 8000Hz clock rate).
                      Minimum is 160 per RFC 4733.
            volume: The DTMF volume level (0-63). Default is 10.

        Raises:
            RTPParseError: If telephone-event payload type is not negotiated
                           in the SDP (no dynamic payload type for EVENT).
            ValueError: If the digit is not a valid DTMF character.
        """
        # Find the dynamic payload type number for telephone-event
        dtmf_pt = None
        for pt_num, pt_type in self.assoc.items():
            if pt_type == PayloadType.EVENT:
                dtmf_pt = pt_num
                break

        if dtmf_pt is None:
            raise RTPParseError(
                "Cannot send DTMF: telephone-event payload type "
                "not negotiated in SDP"
            )

        event = DTMFEvent(digit, volume)

        # Per RFC 2833/4733, the minimum event duration is 160 timestamp
        # units (20ms at 8000Hz). Shorter durations are clamped.
        if duration < 160:
            duration = 160

        # Calculate the packet interval based on the audio clock rate.
        # telephone-event uses the same clock rate as the audio codec
        # (typically 8000Hz). We send packets every ~20ms (160 timestamp
        # units at 8000Hz).
        packet_interval_ts = 160  # timestamp units between packets
        # Number of intermediate packets (not counting first and last)
        num_intermediate = max(0, (duration // packet_interval_ts) - 1)

        # Save current sequence/timestamp state so we can restore after
        # DTMF burst. DTMF packets use their own sequence numbering
        # interleaved with audio, but we need to advance the counters.
        seq = self.outSequence
        ts = self.outTimestamp

        # --- Packet 1: Start of event (marker bit = 1) ---
        payload = event.to_bytes(end=False, duration=packet_interval_ts)
        packet = self._build_rtp_packet(
            payload=payload,
            payload_type=dtmf_pt,
            marker=True,
            sequence=seq,
            timestamp=ts,
        )
        self._send_rtp_packet(packet)
        seq += 1

        # --- Intermediate packets: event in progress ---
        current_duration = packet_interval_ts
        for _ in range(num_intermediate):
            current_duration += packet_interval_ts
            payload = event.to_bytes(end=False, duration=current_duration)
            packet = self._build_rtp_packet(
                payload=payload,
                payload_type=dtmf_pt,
                marker=False,
                sequence=seq,
                timestamp=ts,
            )
            self._send_rtp_packet(packet)
            seq += 1
            # Sleep for the packet interval to pace transmission
            delay = packet_interval_ts / PayloadType.EVENT.rate
            time.sleep(delay)

        # --- Final packet: end bit set ---
        final_duration = max(current_duration + packet_interval_ts, duration)
        payload = event.to_bytes(end=True, duration=final_duration)
        packet = self._build_rtp_packet(
            payload=payload,
            payload_type=dtmf_pt,
            marker=False,
            sequence=seq,
            timestamp=ts,
        )
        self._send_rtp_packet(packet)
        seq += 1

        # --- Retransmit final packet 2 more times for redundancy ---
        # (RFC 2833 section 3.6 recommends 3 total transmissions of
        # the final packet)
        for _ in range(2):
            payload = event.to_bytes(end=True, duration=final_duration)
            packet = self._build_rtp_packet(
                payload=payload,
                payload_type=dtmf_pt,
                marker=False,
                sequence=seq,
                timestamp=ts,
            )
            self._send_rtp_packet(packet)
            seq += 1
            delay = packet_interval_ts / PayloadType.EVENT.rate
            time.sleep(delay)

        # Update the sequence counter so subsequent audio packets
        # continue from where DTMF left off
        self.outSequence = seq
        # Timestamp does NOT advance for DTMF events per RFC 2833;
        # the next audio packet should use the same base timestamp
        # since DTMF replaces audio for that period. However, we
        # advance by the total DTMF duration so audio resumes after.
        self.outTimestamp = ts + final_duration

    def _build_rtp_packet(
        self,
        payload: bytes,
        payload_type: int,
        marker: bool,
        sequence: int,
        timestamp: int,
    ) -> bytes:
        """Build a raw RTP packet from components.

        Args:
            payload: The RTP payload bytes.
            payload_type: The numeric payload type.
            marker: Whether the marker bit should be set.
            sequence: The sequence number.
            timestamp: The timestamp.

        Returns:
            The complete RTP packet as bytes.
        """
        # Version 2, no padding, no extension, CC=0
        byte0 = 0x80
        # Marker bit in bit 7, payload type in bits 0-6
        byte1 = (0x80 if marker else 0x00) | (payload_type & 0x7F)
        packet = bytes([byte0, byte1])
        packet += sequence.to_bytes(2, byteorder="big")
        packet += timestamp.to_bytes(4, byteorder="big")
        packet += self.outSSRC.to_bytes(4, byteorder="big")
        packet += payload
        return packet

    def _send_rtp_packet(self, packet: bytes) -> None:
        """Send a raw RTP packet to the remote endpoint.

        Args:
            packet: The complete RTP packet bytes to send.
        """
        try:
            self.sout.sendto(packet, (self.outIP, self.outPort))
        except OSError:
            warnings.warn(
                "RTP DTMF Packet failed to send!",
                RuntimeWarning,
                stacklevel=2,
            )
