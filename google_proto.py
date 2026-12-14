
from google.protobuf import descriptor_pb2
from google.protobuf import descriptor_pool
from google.protobuf import message_factory
from google.protobuf import duration_pb2


def create_response_class():
    pool = descriptor_pool.Default()

    try:
        return message_factory.GetMessageClass(
            pool.FindMessageTypeByName(
                "google.security.safebrowsing.v5.SearchUrlsResponse"
            )
        )
    except KeyError:
        pass

    file_proto = descriptor_pb2.FileDescriptorProto()
    file_proto.name = "safestep_google_response.proto"
    file_proto.package = "google.security.safebrowsing.v5"
    file_proto.syntax = "proto3"
    file_proto.dependency.append("google/protobuf/duration.proto")

    threat_enum = file_proto.enum_type.add()
    threat_enum.name = "ThreatType"

    for name, number in [
        ("THREAT_TYPE_UNSPECIFIED", 0),
        ("MALWARE", 1),
        ("SOCIAL_ENGINEERING", 2),
        ("UNWANTED_SOFTWARE", 3),
        ("POTENTIALLY_HARMFUL_APPLICATION", 4),
    ]:
        value = threat_enum.value.add()
        value.name = name
        value.number = number

    threat_url = file_proto.message_type.add()
    threat_url.name = "ThreatUrl"

    field = threat_url.field.add()
    field.name = "url"
    field.number = 1
    field.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
    field.type = descriptor_pb2.FieldDescriptorProto.TYPE_STRING

    field = threat_url.field.add()
    field.name = "threat_types"
    field.number = 2
    field.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
    field.type = descriptor_pb2.FieldDescriptorProto.TYPE_ENUM
    field.type_name = ".google.security.safebrowsing.v5.ThreatType"

    response = file_proto.message_type.add()
    response.name = "SearchUrlsResponse"

    field = response.field.add()
    field.name = "threats"
    field.number = 1
    field.label = descriptor_pb2.FieldDescriptorProto.LABEL_REPEATED
    field.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
    field.type_name = ".google.security.safebrowsing.v5.ThreatUrl"

    field = response.field.add()
    field.name = "cache_duration"
    field.number = 2
    field.label = descriptor_pb2.FieldDescriptorProto.LABEL_OPTIONAL
    field.type = descriptor_pb2.FieldDescriptorProto.TYPE_MESSAGE
    field.type_name = ".google.protobuf.Duration"

    pool.AddSerializedFile(file_proto.SerializeToString())

    return message_factory.GetMessageClass(
        pool.FindMessageTypeByName(
            "google.security.safebrowsing.v5.SearchUrlsResponse"
        )
    )


def decode_google_response(content):
    ResponseClass = create_response_class()

    response = ResponseClass()
    response.ParseFromString(content)

    threat_names = {
        1: "MALWARE",
        2: "SOCIAL_ENGINEERING",
        3: "UNWANTED_SOFTWARE",
        4: "POTENTIALLY_HARMFUL_APPLICATION",
    }

    return [
        {
            "url": threat.url,
            "threat_types": [
                threat_names.get(value, "UNKNOWN")
                for value in threat.threat_types
            ],
        }
        for threat in response.threats
    ]
